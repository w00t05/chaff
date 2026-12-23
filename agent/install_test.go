package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testPolicy() Policy {
	return Policy{Service: "shop", Binary: "/usr/bin/node", Mode: "monitor", Seed: "fixed-test-seed"}
}

func TestApplyTopology(t *testing.T) {
	cases := []struct {
		kind  string
		check func(*FrontendConfig) bool
	}{
		{"sidecar", func(f *FrontendConfig) bool { return f == nil }},
		{"edge", func(f *FrontendConfig) bool { return f != nil && f.Edge }},
		{"lb", func(f *FrontendConfig) bool {
			return f != nil && !f.Edge && f.ClientIPHeader == "X-Forwarded-For" && f.TrustedProxyHops == 1
		}},
	}
	for _, c := range cases {
		p := testPolicy()
		applyTopology(&p, frontProfile{kind: c.kind})
		if !c.check(p.Frontend) {
			t.Errorf("%s: frontend = %+v", c.kind, p.Frontend)
		}
	}
}

func TestProfileFor(t *testing.T) {
	cases := map[string]struct{ kind, header string }{
		"nginx":   {"sidecar", ""},
		"apache":  {"lb", "X-Forwarded-For"},
		"caddy":   {"lb", "X-Forwarded-For"},
		"haproxy": {"lb", "X-Forwarded-For"},
		"traefik": {"lb", "X-Forwarded-For"},
		"":        {"edge", ""},
		"unknown": {"edge", ""},
	}
	for front, want := range cases {
		got := profileFor(front)
		if got.kind != want.kind || got.header != want.header {
			t.Errorf("profileFor(%q) = {%s %s}, want {%s %s}", front, got.kind, got.header, want.kind, want.header)
		}
	}
}

func TestFrontSnippetPerFront(t *testing.T) {
	mk := func(name, kind string) installPlan {
		return installPlan{frontName: name, frontKind: kind, entryAddr: "127.0.0.1:9000", entryUnit: "x-divert.service"}
	}
	if s := frontSnippet(mk("apache", "lb"), "n"); !strings.Contains(s, "ProxyPass") || !strings.Contains(s, "127.0.0.1:9000") {
		t.Errorf("apache snippet wrong: %s", s)
	}
	if s := frontSnippet(mk("nginx", "sidecar"), "n"); !strings.Contains(s, "proxy_set_header X-Real-IP") {
		t.Errorf("nginx snippet wrong: %s", s)
	}
	if s := frontSnippet(mk("caddy", "lb"), "n"); !strings.Contains(s, "reverse_proxy 127.0.0.1:9000") {
		t.Errorf("caddy snippet wrong: %s", s)
	}
	if s := frontSnippet(mk("", "edge"), "n"); !strings.Contains(s, "CHAFF is the edge") {
		t.Errorf("edge snippet wrong: %s", s)
	}
	if s := frontSnippet(mk("iis", "lb"), "n"); !strings.Contains(s, "ARR") || !strings.Contains(s, "X-Forwarded-For") || !strings.Contains(s, "127.0.0.1:9000") {
		t.Errorf("iis snippet wrong: %s", s)
	}
}

func TestBuildInstallPlanWindows(t *testing.T) {
	p := testPolicy()
	pl := buildInstallPlan(p, installOpts{front: "lb", osOverride: "windows",
		target: "http://127.0.0.1:3000", accessLog: `C:\inetpub\logs\u_ex.log`})
	if pl.os != "windows" {
		t.Fatalf("os = %s", pl.os)
	}
	if !strings.HasSuffix(pl.binPath, ".exe") {
		t.Errorf("windows binary must end in .exe, got %s", pl.binPath)
	}
	if !strings.Contains(pl.sysmonCfg, "<Sysmon") {
		t.Error("windows plan missing the Sysmon sensor config")
	}
	if len(pl.unitOrder) != 5 {
		t.Fatalf("want 5 services, got %d: %v", len(pl.unitOrder), pl.unitOrder)
	}
	// The reflex component on Windows is watchwin (Sysmon channel + IIS log).
	if pl.roleUnit["watch"] != "" || pl.roleUnit["watchwin"] == "" {
		t.Errorf("windows reflex should be watchwin, roleUnit=%v", pl.roleUnit)
	}
	salt := saltOf(p)
	for _, role := range []string{"guard", "divert", "honeypot", "defend", "watchwin"} {
		svc := pl.roleUnit[role]
		if svc == "" || strings.Contains(svc, role) {
			t.Errorf("service for %s is missing or leaks the role: %q", role, svc)
		}
		if !strings.Contains(svc, verbOf(salt, role)) {
			t.Errorf("service %q should carry the salted alias for %s", svc, role)
		}
	}
	// The install script must be NSSM-based, log each component to its own file,
	// and wire the watchwin service to the Sysmon channel.
	for _, frag := range []string{"nssm install", "AppStdout", "ObjectName LocalSystem", pl.divertLog, winSysmonChannel, verbOf(salt, "divert")} {
		if !strings.Contains(pl.winScript, frag) {
			t.Errorf("install-services.ps1 missing %q", frag)
		}
	}
	if pl.entryUnit != pl.roleUnit["divert"] {
		t.Errorf("entry = %s, want the divert service", pl.entryUnit)
	}
}

func TestInstallWindowsCrossGen(t *testing.T) {
	webroot := t.TempDir()
	os.WriteFile(filepath.Join(webroot, "index.php"), []byte("<?php echo 1;"), 0644)
	os.WriteFile(filepath.Join(webroot, ".env"), []byte("SECRET=x\n"), 0644)
	dir := filepath.Join(t.TempDir(), "inst")
	logDir := filepath.Join(t.TempDir(), "log")

	if err := install([]string{webroot, "--dir", dir, "--log-dir", logDir, "--os", "windows", "--front", "lb", "--mode", "enforce"}); err != nil {
		t.Fatalf("install: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "policy.yaml"))
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	p, err := loadBytes(b)
	if err != nil {
		t.Fatalf("installed policy invalid: %v", err)
	}
	fp := footprintOf(p)
	for _, f := range []string{
		filepath.Join(dir, fp.BinaryName+".exe"),
		filepath.Join(dir, "sysmon-config.xml"),
		filepath.Join(dir, "units", "install-services.ps1"),
	} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("expected Windows artifact %s: %v", f, err)
		}
	}
	// No systemd unit files should be written for a Windows target.
	if ents, _ := os.ReadDir(filepath.Join(dir, "units")); len(ents) != 1 {
		t.Errorf("windows units dir should hold only install-services.ps1, got %d entries", len(ents))
	}
}

func TestLearnDetectsApacheFromHtaccess(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "index.php"), []byte("<?php"), 0644)
	os.WriteFile(filepath.Join(root, ".htaccess"), []byte("RewriteEngine On\n"), 0644)
	stack, binary, _, _ := learnWebroot(root)
	if stack != "apache" || binary != "/usr/sbin/apache2" {
		t.Errorf("htaccess+php should learn apache, got stack=%s binary=%s", stack, binary)
	}
}

func TestBuildInstallPlanFullChainWiring(t *testing.T) {
	p := testPolicy()
	fp := footprintOf(p)
	pl := buildInstallPlan(p, installOpts{front: "sidecar", target: "http://127.0.0.1:3000"})

	if len(pl.units) != 5 {
		t.Fatalf("full chain should have 5 units, got %d: %v", len(pl.units), pl.unitOrder)
	}
	// Units are named by this install's salted verb aliases, not the role, so
	// look them up through the role key. No unit name may contain a role word.
	salt := saltOf(p)
	if pl.entryUnit != pl.roleUnit["divert"] {
		t.Errorf("entry unit = %s, want the divert unit %s", pl.entryUnit, pl.roleUnit["divert"])
	}
	for _, role := range []string{"guard", "divert", "honeypot", "defend", "watch"} {
		name := pl.roleUnit[role]
		if name == "" {
			t.Errorf("no unit for role %s", role)
		}
		if strings.Contains(name, role) {
			t.Errorf("unit name %s leaks the role word %q", name, role)
		}
	}
	wantEntry := fmt.Sprintf("127.0.0.1:%d", fp.DivertPort)
	if pl.entryAddr != wantEntry {
		t.Errorf("sidecar entryAddr = %s, want %s", pl.entryAddr, wantEntry)
	}
	// Divert must run under its salted alias and route to the honeypot + guard
	// ports, listening on the divert port.
	divert := pl.units[pl.roleUnit["divert"]]
	for _, frag := range []string{
		fmt.Sprintf("%s %s 127.0.0.1:%d", verbOf(salt, "divert"), pl.policyPath, fp.DivertPort),
		fmt.Sprintf("http://127.0.0.1:%d", fp.HoneyPort),
		fmt.Sprintf("http://127.0.0.1:%d", fp.GuardPort),
		pl.quarantine,
	} {
		if !strings.Contains(divert, frag) {
			t.Errorf("divert unit missing %q:\n%s", frag, divert)
		}
	}
	// Guard is internal -> loopback on the guard port, under its salted alias.
	guard := pl.units[pl.roleUnit["guard"]]
	if !strings.Contains(guard, fmt.Sprintf("%s %s 127.0.0.1:%d http://127.0.0.1:3000", verbOf(salt, "guard"), pl.policyPath, fp.GuardPort)) {
		t.Errorf("guard unit wiring wrong:\n%s", guard)
	}
	// Defend must read exactly the logs the producers write.
	defend := pl.units[pl.roleUnit["defend"]]
	for _, lg := range []string{pl.reflexLog, pl.guardLog, pl.divertLog} {
		if !strings.Contains(defend, lg) {
			t.Errorf("defend unit missing log %s", lg)
		}
	}
	if !strings.Contains(guard, "StandardOutput=append:"+pl.guardLog) {
		t.Errorf("guard must log to the file defend reads")
	}
}

func TestBuildInstallPlanMinimalAndTopologies(t *testing.T) {
	p := testPolicy()
	fp := footprintOf(p)

	salt := saltOf(p)
	min := buildInstallPlan(p, installOpts{front: "sidecar", minimal: true})
	if len(min.units) != 1 || min.entryUnit != min.roleUnit["guard"] {
		t.Fatalf("minimal should be guard-only, got %v", min.unitOrder)
	}
	if min.entryAddr != fmt.Sprintf("127.0.0.1:%d", fp.GuardPort) {
		t.Errorf("minimal sidecar entry = %s", min.entryAddr)
	}

	edge := buildInstallPlan(p, installOpts{front: "edge", minimal: true, listen: "0.0.0.0:8443"})
	if edge.entryAddr != "0.0.0.0:8443" {
		t.Errorf("edge entry = %s, want the public listen", edge.entryAddr)
	}
	eg := edge.units[edge.roleUnit["guard"]]
	if !strings.Contains(eg, verbOf(salt, "guard")+" "+edge.policyPath+" 0.0.0.0:8443") {
		t.Errorf("edge minimal guard must bind the public listen:\n%s", eg)
	}

	lb := buildInstallPlan(p, installOpts{front: "lb"})
	if lb.entryAddr != fmt.Sprintf("0.0.0.0:%d", fp.DivertPort) {
		t.Errorf("lb entry = %s, want 0.0.0.0:divertport", lb.entryAddr)
	}

	nlb := buildInstallPlan(p, installOpts{front: "nlb", listen: "0.0.0.0:80"})
	if nlb.entryAddr != "0.0.0.0:80" {
		t.Errorf("nlb entry = %s, want the public listen", nlb.entryAddr)
	}
}

func TestApplyTopologyNLBAndTrusted(t *testing.T) {
	p := testPolicy()
	applyTopology(&p, frontProfile{kind: "nlb", proxy: true})
	if p.Frontend == nil || !p.Frontend.ProxyProtocol {
		t.Errorf("nlb should set proxy_protocol, got %+v", p.Frontend)
	}
	p2 := testPolicy()
	applyTopology(&p2, frontProfile{kind: "lb", header: "X-Forwarded-For", hops: 2, trusted: []string{"10.0.0.0/8"}})
	if p2.Frontend == nil || p2.Frontend.TrustedProxyHops != 2 || len(p2.Frontend.TrustedProxies) != 1 {
		t.Errorf("lb trusted-proxies not carried: %+v", p2.Frontend)
	}
}

func TestInstallEndToEnd(t *testing.T) {
	webroot := t.TempDir()
	os.WriteFile(filepath.Join(webroot, "index.php"), []byte("<?php echo 1;"), 0644)
	os.WriteFile(filepath.Join(webroot, ".env"), []byte("SECRET=x\n"), 0644)
	dir := filepath.Join(t.TempDir(), "inst")
	logDir := filepath.Join(t.TempDir(), "log")

	// Silence the learner's stderr chatter during the test.
	if err := install([]string{webroot, "--dir", dir, "--log-dir", logDir, "--front", "edge", "--mode", "enforce"}); err != nil {
		t.Fatalf("install: %v", err)
	}

	// Policy, profile, binary, Tetragon policies and the units must all exist,
	// and the installed policy must load and carry the overrides.
	pol := filepath.Join(dir, "policy.yaml")
	b, err := os.ReadFile(pol)
	if err != nil {
		t.Fatalf("read installed policy: %v", err)
	}
	p, err := loadBytes(b)
	if err != nil {
		t.Fatalf("installed policy invalid: %v", err)
	}
	if p.Mode != "enforce" {
		t.Errorf("mode = %s, want enforce (override)", p.Mode)
	}
	if p.Frontend == nil || !p.Frontend.Edge {
		t.Errorf("frontend = %+v, want edge", p.Frontend)
	}
	fp := footprintOf(p)
	must := []string{
		filepath.Join(dir, fp.BinaryName),
		filepath.Join(dir, "honeypot-profile.json"),
		filepath.Join(dir, fp.PolicyName+"-enf.yaml"),
		filepath.Join(dir, fp.PolicyName+"-den.yaml"),
		filepath.Join(dir, fp.PolicyName+"-self.yaml"), // self-tamper watch
		// guard unit named by its salted alias, not "guard".
		filepath.Join(dir, "units", fp.BinaryName+"-"+verbOf(saltOf(p), "guard")+".service"),
	}
	for _, f := range must {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("expected %s: %v", f, err)
		}
	}
	// The self-tamper policy must watch this install's own dirs and exclude the
	// agent's own binary (so its logging doesn't self-trip).
	sb, _ := os.ReadFile(filepath.Join(dir, fp.PolicyName+"-self.yaml"))
	for _, frag := range []string{"-self", dir, filepath.Join(dir, fp.BinaryName), "NotIn"} {
		if !strings.Contains(string(sb), frag) {
			t.Errorf("self policy missing %q:\n%s", frag, sb)
		}
	}
	// The installed binary must be executable.
	if fi, err := os.Stat(filepath.Join(dir, fp.BinaryName)); err != nil || fi.Mode()&0100 == 0 {
		t.Errorf("installed binary not executable")
	}
}

func TestTetraStatus(t *testing.T) {
	if !strings.Contains(tetraStatus(true), "available") {
		t.Error("present status should read as available")
	}
	if !strings.Contains(tetraStatus(false), "OFF") {
		t.Error("absent status should flag reflexes OFF")
	}
}

func TestInstallRejectsBadArgs(t *testing.T) {
	if err := install([]string{"--dry-run"}); err == nil {
		t.Error("want error when WEBROOT is not first")
	}
	if err := install([]string{t.TempDir(), "--front", "bogus"}); err == nil {
		t.Error("want error for bad --front")
	}
}
