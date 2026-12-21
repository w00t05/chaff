package main

import "testing"

func TestVerbAliasesDistinctStableAndOpaque(t *testing.T) {
	p := testPolicy()
	salt := saltOf(p)
	seen := map[string]string{}
	for _, v := range longRunningVerbs {
		a := verbOf(salt, v)
		if a == "" || a == v {
			t.Errorf("alias for %q is weak: %q", v, a)
		}
		if a2 := verbOf(salt, v); a2 != a {
			t.Errorf("alias for %q unstable: %q vs %q", v, a, a2)
		}
		if prev, ok := seen[a]; ok {
			t.Errorf("alias collision: %q and %q both -> %q", prev, v, a)
		}
		seen[a] = v
	}
}

func TestResolveVerbMapsAliasAndIgnoresOthers(t *testing.T) {
	p := testPolicy()
	salt := saltOf(p)
	for _, v := range longRunningVerbs {
		got, ok := resolveVerb(p, verbOf(salt, v))
		if !ok || got != v {
			t.Errorf("resolveVerb(alias of %q) = %q,%v", v, got, ok)
		}
	}
	// Plaintext verbs and junk are not aliases (they dispatch via the plaintext
	// switch case unchanged).
	for _, s := range []string{"guard", "divert", "install", "zzz", ""} {
		if got, ok := resolveVerb(p, s); ok {
			t.Errorf("resolveVerb(%q) unexpectedly matched -> %q", s, got)
		}
	}
}

func TestVerbAliasesAreInstallSpecific(t *testing.T) {
	a := Policy{Service: "s", Seed: "seed-a"}
	b := Policy{Service: "s", Seed: "seed-b"}
	if verbOf(saltOf(a), "guard") == verbOf(saltOf(b), "guard") {
		t.Error("two installs share a verb alias; footprint is not per-install")
	}
}
