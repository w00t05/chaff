package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func newGuard(inc *[]Incident) *Guard {
	p := Policy{Service: "t", Mode: "enforce", Data: DataPolicy{MaxPerResponse: 5, MaxPerClient: 8, WindowMinutes: 10, LockdownPerClient: 2, RouteBytes: map[string]int{"/big": 10}, Canaries: []string{"canary@example.test"}}}
	return &Guard{p: p, fp: footprintOf(p),
		clients: map[string]*client{}, now: time.Now, report: func(i Incident) { *inc = append(*inc, i) }}
}

func TestHoneytokenCardLeakDetected(t *testing.T) {
	var salt uint64 = 0xC0FFEE
	var inc []Incident
	g := newGuard(&inc)
	g.salt = salt
	// A honeypot-served card for this install, fed back into the real app.
	card := honeyCard(salt, rngOf(42))
	if k, _ := g.check("x", []byte(`{"id":5,"card":"`+card+`"}`)); k != "honeytoken_leak" {
		t.Fatalf("served honeytoken card should flag honeytoken_leak, got %q", k)
	}
	// An ordinary Luhn-valid card must not trip it.
	if k, _ := g.check("y", []byte(`{"card":"4111111111111111"}`)); k == "honeytoken_leak" {
		t.Fatal("ordinary card falsely flagged as honeytoken")
	}
}

func TestGuard(t *testing.T) {
	var inc []Incident
	g := newGuard(&inc)
	clock := time.Now()
	g.now = func() time.Time { return clock }

	// a canary leak is reported, and it SCHEDULES a lockdown...
	if k, _ := g.check("a", []byte("x CANARY@example.test")); k != "canary_record_leak" {
		t.Fatal(k)
	}
	if k, _ := g.check("a", []byte("a@x.com b@x.com c@x.com d@x.com e@x.com f@x.com")); k != "bulk_data_leak" {
		t.Fatal(k)
	}

	// ...but it does NOT tighten anything on the request that tripped it.
	// Right after the canary, a client reaching 3 distinct records (< the
	// normal limit of 8) must still pass: the behaviour change is decoupled
	// from the trigger so an attacker can't correlate the two.
	for i := 0; i < 3; i++ {
		if k, _ := g.check("z", []byte(fmt.Sprintf("z%d@x.com", i))); k != "" {
			t.Fatalf("throttled too early (lockdown leaked its trigger): %s", k)
		}
	}

	// Normal per-client limit (8) is still enforced for a fresh client: over 12
	// distinct records, the 9th onward trip => 4 blocked.
	normal := 0
	for i := 0; i < 12; i++ {
		if k, _ := g.check("n", []byte(fmt.Sprintf("n%d@x.com", i))); k == "data_scraping" {
			normal++
		}
	}
	if normal != 4 {
		t.Fatalf("normal limit: blocked %d, want 4", normal)
	}

	// Advance past the (<=45s) scheduled delay: lockdown is now active and the
	// tightened limit (2) bites a fresh client much sooner => 10 blocked of 12.
	clock = clock.Add(60 * time.Second)
	tight := 0
	for i := 0; i < 12; i++ {
		if k, _ := g.check("m", []byte(fmt.Sprintf("m%d@x.com", i))); k == "data_scraping" {
			tight++
		}
	}
	if tight != 10 {
		t.Fatalf("lockdown limit: blocked %d, want 10", tight)
	}

	for i := 0; i < 50; i++ { // viewing your own record repeatedly is fine
		if k, _ := g.check("c", []byte("me@x.com")); k != "" {
			t.Fatal(k)
		}
	}
}

func TestLuhn(t *testing.T) {
	if !luhn("4242 4242 4242 4242") || luhn("4242424242424241") {
		t.Fatal("luhn")
	}
}

func TestFindSecrets(t *testing.T) {
	// Secret-shaped fixtures are assembled at runtime so no literal token lives
	// in source (keeps secret scanners quiet; the detector still sees the full
	// value). seed.go builds its decoys the same way.
	awsKey := "AKIA" + strings.Repeat("A", 16)
	stripeKey := "sk_live_" + strings.Repeat("a", 24)
	pwHash := "$6$abcd1234$" + strings.Repeat("a", 43)
	body := []byte(`{"aws":"` + awsKey + `","stripe":"` + stripeKey + `","pw":"` + pwHash + `"}`)
	s, kinds := findSecrets(body)
	if len(s) != 3 {
		t.Fatalf("matched %d: %v", len(s), s)
	}
	has := func(k string) bool {
		for _, v := range kinds {
			if v == k {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"aws-key", "stripe-key", "password-hash"} {
		if !has(want) {
			t.Fatalf("kinds=%v missing %s", kinds, want)
		}
	}
	// Non-secrets must NOT match: a git sha, a short etag, a session id.
	if s2, _ := findSecrets([]byte(`"etag":"a1b2c3d4e5f6a7b8","sha":"356a192b7913b04c54574d18c28d46e6395428ab"`)); len(s2) != 0 {
		t.Fatalf("false positive: %v", s2)
	}
}

func TestSecretTripsGuard(t *testing.T) {
	var inc []Incident
	g := newGuard(&inc)
	privKey := "-----BEGIN OPENSSH PRIVATE" + " KEY-----\nb3BlbnNzaC1r"
	if k, _ := g.check("a", []byte(privKey)); k != "secret_material_leak" {
		t.Fatalf("private key not caught: %q", k)
	}
	// A raised bar lets a lone secret through (it still counts as an identifier).
	g.p.Data.MaxSecretsPerResponse = 1
	stripeKey := "sk_live_" + strings.Repeat("a", 24)
	if k, _ := g.check("b", []byte("token "+stripeKey)); k != "" {
		t.Fatalf("one secret under the bar should pass: %q", k)
	}
	// -1 disables the check entirely.
	g.p.Data.MaxSecretsPerResponse = -1
	awsKey := "AKIA" + strings.Repeat("A", 16)
	if k, _ := g.check("c", []byte(awsKey+" AKIA"+strings.Repeat("B", 16))); k != "" {
		t.Fatalf("disabled check still fired: %q", k)
	}
}

func TestGenCanaries(t *testing.T) {
	a := genCanaries(1)
	if len(a) != 4 {
		t.Fatalf("want 4 canaries, got %d: %v", len(a), a)
	}
	if strings.Join(a, ",") != strings.Join(genCanaries(1), ",") {
		t.Fatal("not deterministic for one salt")
	}
	if strings.Join(a, ",") == strings.Join(genCanaries(2), ",") {
		t.Fatal("identical across different salts")
	}
	if card := a[len(a)-1]; len(card) != 16 || !luhn(card) {
		t.Fatalf("bad canary card %q", card)
	}
	// A generated canary, once planted, trips the guard like any other.
	var inc []Incident
	g := newGuard(&inc)
	g.p.Data.Canaries = append(g.p.Data.Canaries, a[0])
	if k, _ := g.check("x", []byte("row: "+a[0]+" ...")); k != "canary_record_leak" {
		t.Fatalf("planted canary not caught: %q", k)
	}
}

func TestSynthRecordSingle(t *testing.T) {
	// a known record endpoint synthesizes one believable record
	ct, b, ok := synthRecord(httptest.NewRequest("GET", "/account?id=7", nil))
	if !ok || ct != "application/json" || !bytes.Contains(b, []byte("{")) {
		t.Fatalf("account synth: ok=%v ct=%q", ok, ct)
	}
	// a bulk endpoint is collapsed to a single record, never a dump
	_, b2, ok2 := synthRecord(httptest.NewRequest("GET", "/search?q=a", nil))
	if !ok2 || bytes.HasPrefix(bytes.TrimSpace(b2), []byte("[")) {
		t.Fatalf("search synth should collapse to one object, got %q", b2[:min(40, len(b2))])
	}
	// an unknown path has no plausible fake -> caller falls back to the block body
	if _, _, ok3 := synthRecord(httptest.NewRequest("GET", "/nope", nil)); ok3 {
		t.Fatal("unknown path should not synthesize")
	}
}

func TestProxyBlocksAndHidesBody(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gz" {
			w.Header().Set("Content-Encoding", "gzip")
		}
		if r.URL.Path == "/hdr" {
			w.Header().Set("X-Out", "canary@example.test")
		}
		if r.URL.Path == "/leak" {
			io.WriteString(w, "canary@example.test")
		}
		if r.URL.Path == "/big" {
			io.WriteString(w, "0123456789abcdef")
		}
		io.WriteString(w, "fine")
	}))
	defer app.Close()
	var inc []Incident
	u, _ := url.Parse(app.URL)
	px := httptest.NewServer(newGuard(&inc).handler(u))
	defer px.Close()
	// Blocked responses use the footprint's deception status (default 404,
	// "resource not found") rather than a 403 that advertises a security control.
	for path, want := range map[string]int{"/": 200, "/leak": 404, "/hdr": 404, "/gz": 404, "/big": 404} {
		res, err := http.Get(px.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != want || strings.Contains(string(b), "canary") || res.Header.Get("X-Out") != "" {
			t.Errorf("%s: %d %q", path, res.StatusCode, b)
		}
	}
	if len(inc) != 4 {
		t.Errorf("incidents: %d", len(inc))
	}
}
