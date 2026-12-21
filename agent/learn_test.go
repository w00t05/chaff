package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestLearnWebrootAndTraffic(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "app.js"), []byte("//"), 0644)
	os.WriteFile(filepath.Join(root, ".env"), []byte("DB_PASSWORD=x"), 0600)
	os.MkdirAll(filepath.Join(root, "uploads"), 0755)
	log := filepath.Join(root, "access.log")
	os.WriteFile(log, []byte(strings.Join([]string{
		`{"ip":"1.1.1.1","method":"GET","uri":"/account?id=5","status":200,"ct":"application/json"}`,
		`{"ip":"1.1.1.1","method":"GET","uri":"/account?id=6","status":200,"ct":"application/json"}`,
		`{"ip":"2.2.2.2","method":"GET","uri":"/search?q=a","status":200,"ct":"application/json"}`,
		`{"ip":"9.9.9.9","method":"GET","uri":"/secret-admin","status":404,"ct":""}`,
	}, "\n")), 0644)

	out := t.TempDir()
	if err := learn(root, out, log); err != nil {
		t.Fatal(err)
	}
	var pol Policy
	b, _ := os.ReadFile(filepath.Join(out, "policy.yaml"))
	if err := yaml.Unmarshal(b, &pol); err != nil {
		t.Fatal(err)
	}
	if pol.Mode != "monitor" {
		t.Error("learned policy must start in monitor")
	}
	if !containsSuffix(pol.HidePaths, "/.env") {
		t.Errorf("secret .env not hidden: %v", pol.HidePaths)
	}
	if !containsSuffix(pol.AllowWrite, "uploads/") {
		t.Errorf("writable uploads dir not learned: %v", pol.AllowWrite)
	}
	if !contains(pol.Decoys, "/secret-admin") {
		t.Errorf("404-only path not made a decoy: %v", pol.Decoys)
	}
	if pol.Tarpit == nil || !pol.Tarpit.Enabled {
		t.Error("tarpit should be enabled by default")
	}

	prof, err := loadProfile(filepath.Join(out, "honeypot-profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	if prof.Stack != "node" {
		t.Errorf("stack=%s want node", prof.Stack)
	}
	var acct *Route
	for i := range prof.Routes {
		if prof.Routes[i].Path == "/account" {
			acct = &prof.Routes[i]
		}
	}
	if acct == nil || acct.ContentType != "application/json" || !contains(acct.Params, "id") {
		t.Errorf("/account route not learned faithfully: %+v", acct)
	}
}

func TestProfileClone(t *testing.T) {
	prof := &HoneyProfile{Service: "shop", Routes: []Route{{Path: "/thing", ContentType: "application/json"}}}
	ct, value, _, known := profileResponse(prof, "/thing", "id=1")
	if !known || !strings.Contains(ct, "json") || value == nil {
		t.Fatalf("clone failed: %s %v %v", ct, value, known)
	}
	if _, _, _, k := profileResponse(prof, "/missing", ""); k {
		t.Fatal("unknown path should not be known")
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
func containsSuffix(s []string, suf string) bool {
	for _, x := range s {
		if strings.HasSuffix(x, suf) {
			return true
		}
	}
	return false
}
