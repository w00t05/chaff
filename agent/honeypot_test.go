package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFakeCustomerDeterministicAndFake(t *testing.T) {
	installHoney(0xA11CE, nil, nil)
	defer installHoney(0, nil, nil) // restore the default persona for other tests
	a := fakeCustomer(250)
	b := fakeCustomer(250)
	if a["email"] != b["email"] || a["card"] != b["card"] || a["phone"] != b["phone"] {
		t.Fatal("not deterministic for a fixed install")
	}
	email := strings.ToLower(a["email"].(string))
	if strings.Contains(email, ".test") || strings.Contains(email, "example") {
		t.Fatalf("placeholder domain in email: %v", a["email"])
	}
	if !strings.Contains(email, "@") || !luhn(a["card"].(string)) {
		t.Fatalf("record not well-formed: %v", a)
	}
	// Self-verifying: CHAFF recognises its own served card under this salt...
	if !isHoneyCard(0xA11CE, a["card"].(string)) {
		t.Fatalf("served card not recognised as a honeytoken: %v", a["card"])
	}
	// ...and not under a different install's salt (the MAC is keyed).
	if isHoneyCard(0xBEEF, a["card"].(string)) {
		t.Fatal("card verified under the wrong salt")
	}
	// Salt-seeded: a different install produces a different person for the same
	// id, so no two deployments share fake data.
	installHoney(0xB0B, nil, nil)
	if c := fakeCustomer(250); c["email"] == a["email"] && c["card"] == a["card"] {
		t.Fatal("fake data is not per-install unique")
	}
}

func TestLocalesPhonesAndFold(t *testing.T) {
	// asciiFold keeps accented names email-safe.
	for name, want := range map[string]string{"Müller": "muller", "José": "jose", "Chloé": "chloe", "Jiménez": "jimenez"} {
		if got := asciiFold(name); got != want {
			t.Errorf("asciiFold(%q) = %q, want %q", name, got, want)
		}
	}
	// The US exchange is never the 555 fiction prefix.
	r := rngOf(7)
	for i := 0; i < 3000; i++ {
		ph := phoneUS(r)
		j := strings.Index(ph, ") ")
		if j < 0 || ph[j+2:j+5] == "555" {
			t.Fatalf("US phone has a 555 exchange or bad format: %q", ph)
		}
	}
	// honey_locales pins the country: phone country code and ASCII-only email.
	for _, tc := range []struct{ loc, cc string }{{"de", "+49"}, {"fr", "+33"}, {"es", "+34"}, {"au", "+61"}, {"gb", "+44"}} {
		installHoney(99, nil, []string{tc.loc})
		for id := 0; id < 50; id++ {
			rec := fakeCustomer(id)
			if !strings.HasPrefix(rec["phone"].(string), tc.cc) {
				t.Fatalf("%s locale phone = %q, want prefix %s", tc.loc, rec["phone"], tc.cc)
			}
			for _, b := range []byte(rec["email"].(string)) {
				if b > 127 {
					t.Fatalf("%s locale email not ASCII: %q", tc.loc, rec["email"])
				}
			}
		}
	}
	installHoney(0, nil, nil)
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
