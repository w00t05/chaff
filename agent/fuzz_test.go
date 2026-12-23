package main

import "testing"

// Fuzz harnesses for the untrusted-input parsers: response-body scanners, the
// Tetragon/incident log decoders, and the JWT claim reader. They assert only
// that these never panic or hang on arbitrary input — the guard runs inline on
// attacker-influenced bytes, so a crash here is a denial of service. Run e.g.
//
//	go test -run=^$ -fuzz=FuzzFindPII -fuzztime=20s

func FuzzFindPII(f *testing.F) {
	f.Add([]byte(`{"email":"a@b.com","card":"4111 1111 1111 1111"}`))
	f.Add([]byte("no identifiers here at all"))
	f.Add([]byte("@@@@ 1234567890123456789 ... @"))
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = findPII(b)
		_ = hasLongDigitRun(b, 13)
	})
}

func FuzzFindSecrets(f *testing.F) {
	f.Add([]byte(`AKIA` + "AAAAAAAAAAAAAAAA" + ` sk_live_` + "aaaaaaaaaaaaaaaaaaaaaaaa"))
	f.Add([]byte("-----BEGIN OPENSSH PRIVATE KEY-----\nxxxx"))
	f.Add([]byte("$6$abcd1234$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
	f.Add([]byte("nothing secret"))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = findSecrets(b)
	})
}

func FuzzInspectable(f *testing.F) {
	f.Add("application/json; charset=utf-8")
	f.Add("image/png")
	f.Add("")
	f.Fuzz(func(t *testing.T, ct string) {
		_ = inspectable(ct)
	})
}

func FuzzParseKernel(f *testing.F) {
	f.Add([]byte(`{"time":"2026-01-01T00:00:00Z","process_kprobe":{"function_name":"security_bprm_check","action":"KPROBE_ACTION_OVERRIDE","policy_name":"pol","args":[{"x":1}]}}`))
	f.Add([]byte(`{}`))
	f.Add([]byte("not json"))
	p := Policy{Service: "s", Binary: "/b", Mode: "monitor"}
	f.Fuzz(func(t *testing.T, line []byte) {
		_ = parseKernel(p, "pol", line)
	})
}

func FuzzParseIncident(f *testing.F) {
	f.Add([]byte(`{"kind":"unexpected_exec","candidate_requests":[{"ip":"1.2.3.4"}]}`))
	f.Add([]byte(`{"kind":""}`))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, line []byte) {
		_, _ = parseIncident(line)
	})
}

func FuzzJWTClaims(f *testing.F) {
	f.Add("eyJhbGciOiJub25lIn0.eyJzdWIiOiI0MiJ9.sig")
	f.Add("....")
	f.Add("not-a-jwt")
	f.Fuzz(func(t *testing.T, tok string) {
		_ = jwtClaims(tok)
	})
}
