package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFakeCustomerDeterministicAndFake(t *testing.T) {
	a := fakeCustomer(250)
	b := fakeCustomer(250)
	if a["email"] != b["email"] {
		t.Fatal("not deterministic")
	}
	if !strings.Contains(a["email"].(string), honeyDomain) {
		t.Fatalf("real-looking email leaked: %v", a["email"])
	}
}

func TestFakeQuoteNeverExecutes(t *testing.T) {
	// Every branch returns a canned string; there is no eval path at all.
	for _, f := range []string{"require('child_process').execSync('id')", "readFileSync('/etc/passwd')", "writeFileSync('x')", "net.connect(4444)"} {
		if fakeQuote(f) == "" {
			t.Fatalf("empty fake for %q", f)
		}
	}
	if fakeQuote("require('child_process').execSync('id')") != "uid=0(root) gid=0(root) groups=0(root)\n" {
		t.Fatal("exec lie wrong")
	}
}

func TestHoneypotServesOnlyFake(t *testing.T) {
	s := httptest.NewServer(honeypotHandler("customer-portal", nil))
	defer s.Close()
	get := func(p string) string {
		res, _ := http.Get(s.URL + p)
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}
	env := get("/.env")
	if !strings.Contains(env, "AWS_SECRET_ACCESS_KEY=") || !strings.Contains(env, "DB_PASSWORD=") {
		t.Fatalf("env does not look like a secrets file: %q", env)
	}
	if strings.Contains(get("/search?q=x"), "mail.example") {
		t.Fatal("real domain present")
	}
	if !strings.Contains(get("/account?id=1"), honeyDomain) {
		t.Fatal("account not fake")
	}
}
