package main

import (
	"encoding/json"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestGenerateSelfShape(t *testing.T) {
	p := testPolicy()
	fp := footprintOf(p)
	y, err := yaml.Marshal(generateSelf(p))
	if err != nil {
		t.Fatal(err)
	}
	s := string(y)
	for _, frag := range []string{
		fp.PolicyName + "-self",             // its own policy name
		fp.InstallDir,                       // watches the install dir
		fp.LogDir,                           // and the log dir
		fp.InstallDir + "/" + fp.BinaryName, // excluding the agent's own binary
		"NotIn",                             // via a NotIn binary selector
		"security_file_permission",          // on the write hook
		"Post",                              // detect-only, never Override
	} {
		if !strings.Contains(s, frag) {
			t.Errorf("self policy missing %q:\n%s", frag, s)
		}
	}
	if strings.Contains(s, "Override") {
		t.Errorf("self policy must be detect-only (no Override):\n%s", s)
	}
}

func TestParseKernelRecognizesSelfTamper(t *testing.T) {
	p := testPolicy()
	name := footprintOf(p).PolicyName
	line, _ := json.Marshal(map[string]any{
		"time": "2026-12-20T00:00:00Z",
		"process_kprobe": map[string]any{
			"function_name": "security_file_permission",
			"action":        "KPROBE_ACTION_POST",
			"policy_name":   name + "-self",
			"args":          []any{map[string]any{"file_arg": map[string]any{"path": "/usr/lib/x/policy.yaml"}}},
		},
	})
	inc := parseKernel(p, name, line)
	if inc == nil {
		t.Fatal("self-tamper event not recognized")
	}
	if inc.Kind != "self_tamper" {
		t.Errorf("kind = %q, want self_tamper", inc.Kind)
	}
	if inc.Blocked {
		t.Error("self_tamper is detect-only; Blocked must be false")
	}
	// And the brain must treat it as a top-weight signal.
	if weights["self_tamper"] < weights["canary_record_leak"] {
		t.Errorf("self_tamper weight %d should be top-tier", weights["self_tamper"])
	}
}
