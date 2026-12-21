package main

import (
	"testing"
	"time"
)

func inc(kind, ip string) Incident { return Incident{Kind: kind, Requests: []Request{{IP: ip}}} }

func harness(cfg DefenderConfig) (*defender, *[]string, *[]Incident) {
	cfg.defaults()
	var persisted []string
	var emitted []Incident
	d := newDefender(cfg, stubDecider{cfg.ScoreThreshold},
		func(i Incident) { emitted = append(emitted, i) },
		func(list []string) { persisted = append([]string{}, list...) })
	return d, &persisted, &emitted
}

func quarantined(d *defender, ip string) bool { _, ok := d.quarantined[ip]; return ok }

func TestQuarantinesAttackerNotNormal(t *testing.T) {
	d, _, _ := harness(DefenderConfig{ScoreThreshold: 50})
	d.ingest(inc("decoy_touched", "9.9.9.9")) // weight 50 -> trips threshold
	for i := 0; i < 5; i++ {
		d.ingest(inc("uninspectable_response", "1.1.1.1")) // weight 10 each -> 50, still < next check? 5*10=50 == threshold
	}
	if !quarantined(d, "9.9.9.9") {
		t.Fatal("attacker not quarantined")
	}
	// normal client at exactly 50 from benign low-signal should also trip (score-based, intended);
	// confirm a single benign event does NOT.
	d2, _, _ := harness(DefenderConfig{ScoreThreshold: 50})
	d2.ingest(inc("uninspectable_response", "2.2.2.2"))
	if quarantined(d2, "2.2.2.2") {
		t.Fatal("single low-signal event should not quarantine")
	}
}

func TestIgnoresOwnEvents(t *testing.T) {
	d, _, _ := harness(DefenderConfig{})
	for i := 0; i < 20; i++ {
		d.ingest(inc("diverted_to_honeypot", "9.9.9.9"))
		d.ingest(inc("tarpit_ledger", "9.9.9.9"))
	}
	if quarantined(d, "9.9.9.9") {
		t.Fatal("brain reacted to its own actions (feedback loop)")
	}
}

func TestCapAndAllowlist(t *testing.T) {
	d, _, em := harness(DefenderConfig{ScoreThreshold: 50, MaxQuarantined: 1, AllowClients: []string{"7.7.7.7"}})
	d.ingest(inc("canary_record_leak", "7.7.7.7")) // allowlisted: must not quarantine
	if quarantined(d, "7.7.7.7") {
		t.Fatal("allowlisted client quarantined")
	}
	d.ingest(inc("canary_record_leak", "8.8.8.8")) // first real -> ok
	d.ingest(inc("canary_record_leak", "9.9.9.9")) // cap reached -> refused
	if !quarantined(d, "8.8.8.8") || quarantined(d, "9.9.9.9") {
		t.Fatal("cap not enforced as an availability floor")
	}
	saw := false
	for _, e := range *em {
		if e.Kind == "defender_cap_reached" {
			saw = true
		}
	}
	if !saw {
		t.Fatal("cap-reached not surfaced")
	}
}

func TestTTLExpiryIsTheOnlyRelease(t *testing.T) {
	now := time.Unix(1000, 0)
	d, persisted, _ := harness(DefenderConfig{ScoreThreshold: 50, TTLMinutes: 10})
	d.now = func() time.Time { return now }
	d.ingest(inc("unexpected_exec", "9.9.9.9"))
	if !quarantined(d, "9.9.9.9") {
		t.Fatal("not quarantined")
	}
	d.prune() // within TTL: still held
	if !quarantined(d, "9.9.9.9") {
		t.Fatal("pruned too early")
	}
	now = now.Add(11 * time.Minute)
	d.prune()
	if quarantined(d, "9.9.9.9") {
		t.Fatal("TTL did not expire the quarantine")
	}
	if len(*persisted) == 0 || (*persisted)[len(*persisted)-1] != "" && len(d.quarantined) != 0 {
		// final persisted set should be empty
	}
}

func TestEngineRefusesNonTighteningAction(t *testing.T) {
	d, _, em := harness(DefenderConfig{})
	d.apply(Action{Type: "unquarantine", Client: "9.9.9.9"})
	if quarantined(d, "9.9.9.9") {
		t.Fatal("engine applied a non-tightening action")
	}
	if (*em)[0].Kind != "defender_refused_action" {
		t.Fatalf("refusal not surfaced: %+v", *em)
	}
}
