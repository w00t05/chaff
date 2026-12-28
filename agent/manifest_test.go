package main

import (
	"path/filepath"
	"testing"
)

// A manifest written by an install must round-trip and let resolveManifest find
// it from the installed policy path — the anchor status/uninstall rely on.
func TestManifestRoundTripAndResolve(t *testing.T) {
	p := Policy{Service: "demo", Mode: "monitor", Binary: "/usr/bin/node"}
	pl := buildInstallPlan(p, installOpts{target: "http://127.0.0.1:3000", front: "sidecar"})
	dir := t.TempDir()
	pl.installDir = dir
	pl.policyPath = filepath.Join(dir, "policy.yaml")

	mf := manifestFrom(pl, installOpts{target: "http://127.0.0.1:3000"}, "monitor", pl.fp.PolicyName)
	if err := writeManifest(dir, mf); err != nil {
		t.Fatalf("writeManifest: %v", err)
	}

	got, ok, err := readManifest(dir)
	if err != nil || !ok {
		t.Fatalf("readManifest ok=%v err=%v", ok, err)
	}
	if got.GuardPort != pl.fp.GuardPort || got.Mode != "monitor" {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
	if len(got.UnitOrder) != len(pl.unitOrder) || len(got.RoleUnit) == 0 {
		t.Fatalf("unit set not captured: order=%v roles=%v", got.UnitOrder, got.RoleUnit)
	}
	if len(got.ReflexNames) != 3 {
		t.Fatalf("want 3 reflex policy names for teardown, got %v", got.ReflexNames)
	}

	// resolveManifest finds it via the policy's dir, and reports it is NOT derived.
	rmf, derived := resolveManifest(pl.policyPath, p)
	if derived {
		t.Fatalf("resolveManifest should find the written manifest, got derived")
	}
	if rmf.GuardPort != pl.fp.GuardPort {
		t.Fatalf("resolved wrong manifest: %+v", rmf)
	}
}

// With no manifest anywhere, resolveManifest must synthesize a usable plan and
// flag it derived, so status/uninstall still work on a pre-manifest install.
func TestResolveManifestDerivedFallback(t *testing.T) {
	p := Policy{Service: "demo", Mode: "enforce", Binary: "/usr/bin/node",
		Footprint: &FootprintConfig{InstallDir: filepath.Join(t.TempDir(), "nope")}}
	mf, derived := resolveManifest(filepath.Join(t.TempDir(), "policy.yaml"), p)
	if !derived {
		t.Fatalf("want derived=true with no manifest on disk")
	}
	if len(mf.UnitOrder) == 0 || mf.GuardPort == 0 {
		t.Fatalf("derived manifest should still carry a plan: %+v", mf)
	}
}

func TestLoopbackOf(t *testing.T) {
	cases := map[string]string{
		"0.0.0.0:80":      "127.0.0.1:80",
		"127.0.0.1:21131": "127.0.0.1:21131",
		"":                "",
	}
	for in, want := range cases {
		if got := loopbackOf(in); got != want {
			t.Errorf("loopbackOf(%q)=%q want %q", in, got, want)
		}
	}
}

// portChecks must drop the honeypot in the minimal (guard-only) chain.
func TestPortChecksMinimal(t *testing.T) {
	full := portChecks(manifest{EntryAddr: "127.0.0.1:1", GuardPort: 2, HoneyPort: 3})
	if len(full) != 3 {
		t.Fatalf("full chain: want 3 port checks, got %d", len(full))
	}
	min := portChecks(manifest{EntryAddr: "127.0.0.1:1", GuardPort: 2, HoneyPort: 3, Minimal: true})
	if len(min) != 1 || min[0].role != "entry" {
		t.Fatalf("minimal chain: want only the entry check, got %v", min)
	}
}

// The reflex watcher being down with no kernel sensor is the expected state and
// must NOT count against the status verdict; any other down unit is a failure.
func TestReflexWatchExpectedOff(t *testing.T) {
	cases := []struct {
		role     string
		sensorOn bool
		want     bool
	}{
		{"watch", false, true},    // no sensor -> expected off
		{"watchwin", false, true}, // windows analog
		{"watch", true, false},    // sensor present -> down watch IS a failure
		{"guard", false, false},   // a core unit down is always a failure
		{"divert", false, false},
	}
	for _, c := range cases {
		if got := reflexWatchExpectedOff(c.role, c.sensorOn); got != c.want {
			t.Errorf("reflexWatchExpectedOff(%q, sensorOn=%v)=%v want %v", c.role, c.sensorOn, got, c.want)
		}
	}
}
