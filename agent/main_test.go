package main

import (
	"testing"
	"time"
)

func TestDuring(t *testing.T) {
	reqs := []Request{{Time: 100.5, Dur: 0.4, ID: "hit"}, {Time: 99, Dur: 0.1, ID: "before"}, {Time: 102, Dur: 0.1, ID: "after"}}
	got := during(reqs, time.Unix(100, 300e6))
	if len(got) != 1 || got[0].ID != "hit" {
		t.Fatalf("got %+v", got)
	}
}

func TestParseKernelIgnoresOtherPolicies(t *testing.T) {
	p := Policy{Service: "a"}
	name := footprintOf(p).PolicyName // salt-derived, not a fixed "zd-"/"chaff-" string
	mk := func(pol, act string) []byte {
		return []byte(`{"time":"2026-12-17T00:00:00Z","process_kprobe":{"function_name":"security_bprm_check","policy_name":"` + pol + `","action":"` + act + `"}}`)
	}
	if parseKernel(p, name, mk("some-other-policy", "KPROBE_ACTION_OVERRIDE")) != nil {
		t.Fatal("other policy accepted")
	}
	if i := parseKernel(p, name, mk(name, "KPROBE_ACTION_OVERRIDE")); i == nil || !i.Blocked || i.Kind != "unexpected_exec" {
		t.Fatalf("got %+v", i)
	}
	if i := parseKernel(p, name, mk(name, "KPROBE_ACTION_POST")); i == nil || i.Blocked {
		t.Fatalf("monitor event reported as blocked: %+v", i)
	}
}

func TestCheckLoaded(t *testing.T) {
	p := Policy{Service: "a", Mode: "enforce"}
	n := footprintOf(p).PolicyName
	for list, ok := range map[string]bool{
		"": false,
		"3 " + n + " grpc load_error 0 (global) 0 B unknown 0 0 0":                   false,
		"2 " + n + " grpc enabled 0 (global) generic_kprobe 1 kB monitor_only 0 0 0": false,
		"2 " + n + " grpc enabled 0 (global) generic_kprobe 1 kB enforce 0 0 0":      true,
	} {
		if (checkLoaded(p, list) == nil) != ok {
			t.Errorf("%q: want ok=%v", list, ok)
		}
	}
}
