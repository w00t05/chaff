package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFakeCustomerDeterministicAndFake(t *testing.T) {
	installHoney(0xA11CE, nil)
	a := fakeCustomer(250)
	b := fakeCustomer(250)
	if a["email"] != b["email"] || a["card"] != b["card"] || a["phone"] != b["phone"] {
		t.Fatal("not deterministic for a fixed install")
	}
	email := strings.ToLower(a["email"].(string))
	phone := a["phone"].(string)
	// Realistic now, not a placeholder: no .test/example domain, no 555 prefix.
	if strings.Contains(email, ".test") || strings.Contains(email, "example") {
		t.Fatalf("placeholder domain in email: %v", a["email"])
	}
	if strings.Contains(phone, "555") {
		t.Fatalf("fiction 555 prefix in phone: %v", phone)
	}
	if !strings.Contains(email, "@") || !luhn(a["card"].(string)) {
		t.Fatalf("record not well-formed: %v", a)
	}
	// Salt-seeded: a different install must produce a different person for the
	// same id, so no two deployments share fake data.
	installHoney(0xB0B, nil)
	if c := fakeCustomer(250); c["email"] == a["email"] && c["card"] == a["card"] {
		t.Fatal("fake data is not per-install unique")
	}
	installHoney(0, nil) // restore the default persona for the other tests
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
	acct := get("/account?id=1")
	if !strings.Contains(acct, "@") || !strings.Contains(acct, "\"card\"") {
		t.Fatalf("account is not a fake customer record: %q", acct)
	}
	if strings.Contains(acct, ".test") || strings.Contains(acct, "example") {
		t.Fatalf("served data still carries a placeholder tell: %q", acct)
	}
}
