package main

import (
	"regexp"
	"testing"
)

func TestFootprintSaltDerivedAndUnique(t *testing.T) {
	a := footprintOf(Policy{Service: "shop", Seed: "s1"})
	b := footprintOf(Policy{Service: "shop", Seed: "s1"})
	c := footprintOf(Policy{Service: "shop", Seed: "s2"})
	// deterministic for a given salt...
	if a.PolicyName != b.PolicyName || a.GuardPort != b.GuardPort || a.InstallDir != b.InstallDir {
		t.Fatal("footprint not deterministic for one salt")
	}
	// ...but a different install shares no signature.
	if a.PolicyName == c.PolicyName || a.InstallDir == c.InstallDir || a.GuardPort == c.GuardPort {
		t.Fatal("two installs share a footprint")
	}
	// carries no product string an attacker could grep for.
	rfc := regexp.MustCompile(`^[a-z][a-z0-9]*$`)
	if !rfc.MatchString(a.PolicyName) {
		t.Fatalf("policy name not RFC1123-safe/neutral: %q", a.PolicyName)
	}
	for _, s := range []string{a.PolicyName, a.BinaryName, a.InstallDir, a.LogDir} {
		if regexp.MustCompile(`(?i)zd|chaff`).MatchString(s) {
			t.Fatalf("footprint leaks a product name: %q", s)
		}
	}
	if a.GuardPort == a.DivertPort || a.DivertPort == a.HoneyPort || a.GuardPort == a.HoneyPort {
		t.Fatalf("ports collide: %d/%d/%d", a.GuardPort, a.DivertPort, a.HoneyPort)
	}
}

func TestFootprintOperatorOverrides(t *testing.T) {
	fp := footprintOf(Policy{Service: "shop", Footprint: &FootprintConfig{
		PolicyName: "pinned-name", InstallDir: "/srv/x", GuardPort: 9001, BlockStatus: 403, BlockBody: "nope",
	}})
	if fp.PolicyName != "pinned-name" || fp.InstallDir != "/srv/x" || fp.GuardPort != 9001 || fp.BlockStatus != 403 {
		t.Fatalf("operator overrides not honored: %+v", fp)
	}
	if string(fp.BlockBody) != "nope" {
		t.Fatalf("block body override not honored: %q", fp.BlockBody)
	}
	// an unset field still falls back to the salt-derived default
	if fp.LogDir == "" || fp.HoneyPort == 0 {
		t.Fatal("unset fields should keep salt-derived defaults")
	}
}
