package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestDivertRoutesByQuarantine(t *testing.T) {
	real := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "REAL") }))
	honey := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "HONEY") }))
	defer real.Close()
	defer honey.Close()
	qf := filepath.Join(t.TempDir(), "q")
	os.WriteFile(qf, []byte("9.9.9.9\n"), 0644)
	q := &quarantine{path: qf, set: map[string]bool{}}
	q.reload()
	var inc []Incident
	var mu sync.Mutex
	d := &diverter{q: q, real: mustProxy(real.URL), honey: mustProxy(honey.URL), service: "t",
		seen: map[string]bool{}, report: func(i Incident) { mu.Lock(); inc = append(inc, i); mu.Unlock() }}
	srv := httptest.NewServer(d)
	defer srv.Close()
	call := func(ip string) string {
		req, _ := http.NewRequest("GET", srv.URL+"/account?id=5", nil)
		req.Header.Set("X-Real-IP", ip)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}
	if call("1.2.3.4") != "REAL" {
		t.Fatal("normal client not sent to real app")
	}
	if call("9.9.9.9") != "HONEY" || call("9.9.9.9") != "HONEY" {
		t.Fatal("quarantined client not sent to honeypot")
	}
	if len(inc) != 1 { // one diversion incident, deduped per client
		t.Fatalf("incidents=%d", len(inc))
	}
}

func TestResolveClientIP(t *testing.T) {
	mk := func(remote string, hdrs map[string]string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		for k, v := range hdrs {
			r.Header.Set(k, v)
		}
		return r
	}
	cases := []struct {
		name string
		fe   FrontendConfig
		r    *http.Request
		want string
	}{
		{"sidecar X-Real-IP", FrontendConfig{}, mk("10.9.9.9:5", map[string]string{"X-Real-IP": "203.0.113.7"}), "203.0.113.7"},
		{"sidecar falls back to remote", FrontendConfig{}, mk("198.51.100.4:9", nil), "198.51.100.4"},
		{"edge ignores headers", FrontendConfig{Edge: true}, mk("198.51.100.4:9", map[string]string{"X-Real-IP": "1.2.3.4", "X-Forwarded-For": "1.2.3.4"}), "198.51.100.4"},
		{"xff one hop = rightmost", FrontendConfig{ClientIPHeader: "X-Forwarded-For", TrustedProxyHops: 1}, mk("10.0.0.1:1", map[string]string{"X-Forwarded-For": "203.0.113.7, 70.0.0.1, 70.0.0.2"}), "70.0.0.2"},
		{"xff two hops", FrontendConfig{ClientIPHeader: "X-Forwarded-For", TrustedProxyHops: 2}, mk("10.0.0.1:1", map[string]string{"X-Forwarded-For": "203.0.113.7, 70.0.0.1, 70.0.0.2"}), "70.0.0.1"},
	}
	for _, c := range cases {
		if got := resolveClientIP(c.r, c.fe); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}
