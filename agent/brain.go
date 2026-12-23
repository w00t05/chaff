package main

import (
	"fmt"
	"os"
	"sort"
	"sync"
	"time"
)

// The defender brain watches the incident stream and decides who to quarantine.
// The ENGINE (scoring, caps, TTL, allowlist, "only ever tighten") is fixed and
// enforced in code; the Decider only chooses from a fixed set of actions. Today
// that Decider is a rule stub; later an LLM implements the same interface, and
// the engine's guardrails still bind it - attacker text can never widen them.

type DefenderConfig struct {
	ScoreThreshold int      `yaml:"score_threshold"`
	MaxQuarantined int      `yaml:"max_quarantined"` // availability floor: never quarantine more than this
	TTLMinutes     int      `yaml:"ttl_minutes"`     // quarantine auto-expires (reversible by design)
	AllowClients   []string `yaml:"allow_clients"`   // never quarantine these (e.g. monitoring)
}

func (c *DefenderConfig) defaults() {
	if c.ScoreThreshold <= 0 {
		c.ScoreThreshold = 50
	}
	if c.MaxQuarantined <= 0 {
		c.MaxQuarantined = 50
	}
	if c.TTLMinutes <= 0 {
		c.TTLMinutes = 60
	}
}

// weights: how much each incident kind counts toward quarantine. Our OWN
// actions (diversion, tarpit ledger) carry no weight, so the brain never reacts
// to its own effects.
var weights = map[string]int{
	"self_tamper":            100, // someone is touching CHAFF's own files: top signal
	"canary_record_leak":     100,
	"unexpected_exec":        80,
	"unexpected_connection":  70,
	"exfil_budget_global":    80, // aggregate ceiling breached: high signal
	"exfil_budget_principal": 70, // a principal ran far past its role's peers
	"exfil_budget_subnet":    60,
	"bulk_data_leak":         60,
	"exfil_budget_route":     50,
	"unexpected_write":       60,
	"denied_file_access":     50,
	"decoy_touched":          50,
	"data_scraping":          40,
	"oversized_response":     30,
	"uninspectable_response": 10,
	"diverted_to_honeypot":   0,
	"tarpit_ledger":          0,
}

type DefenderInput struct {
	Client    string
	Score     int
	Counts    map[string]int
	LastKinds []string
}

type Action struct {
	Type   string // "quarantine" (the only tightening action for now)
	Client string
	Reason string
}

// Decider is the swap point: stub today, LLM tomorrow. It may only RECOMMEND
// from the fixed Action set; it cannot loosen anything.
type Decider interface {
	Decide(DefenderInput) []Action
}

type stubDecider struct{ threshold int }

func (s stubDecider) Decide(in DefenderInput) []Action {
	if in.Score >= s.threshold {
		return []Action{{Type: "quarantine", Client: in.Client,
			Reason: fmt.Sprintf("score %d >= %d from %v", in.Score, s.threshold, in.Counts)}}
	}
	return nil
}

type caseState struct {
	counts   map[string]int
	score    int
	last     []string
	lastSeen time.Time
}

type defender struct {
	cfg         DefenderConfig
	dec         Decider
	mu          sync.Mutex
	cases       map[string]*caseState
	quarantined map[string]time.Time // client -> expiry
	now         func() time.Time
	emit        func(Incident)
	persist     func([]string)
}

func newDefender(cfg DefenderConfig, dec Decider, emit func(Incident), persist func([]string)) *defender {
	return &defender{cfg: cfg, dec: dec, cases: map[string]*caseState{}, quarantined: map[string]time.Time{},
		now: time.Now, emit: emit, persist: persist}
}

func (d *defender) allow(client string) bool {
	for _, a := range d.cfg.AllowClients {
		if a == client {
			return true
		}
	}
	return false
}

// ingest folds one incident into its client's case and applies any resulting
// decision under the engine's guardrails.
func (d *defender) ingest(i Incident) {
	w, known := weights[i.Kind]
	if !known {
		w = 20 // unknown kinds still count a little; never ignored silently
	}
	if w == 0 || len(i.Requests) == 0 {
		return
	}
	client := i.Requests[0].IP
	if client == "" {
		return
	}
	now := d.now()
	idle := time.Duration(d.cfg.TTLMinutes) * time.Minute
	d.mu.Lock()
	c := d.cases[client]
	if c == nil {
		c = &caseState{counts: map[string]int{}, lastSeen: now}
		d.cases[client] = c
	} else if !c.lastSeen.IsZero() && now.Sub(c.lastSeen) > idle {
		// Stale case: the client went quiet for a full TTL, so its score decays to
		// zero before this new activity folds in. This bounds slow false positives
		// (a benign client no longer accretes a monotonic score for the life of the
		// process) and lets prune reclaim its memory.
		c.counts, c.score, c.last = map[string]int{}, 0, nil
	}
	c.lastSeen = now
	c.counts[i.Kind]++
	c.score += w
	if c.last = append(c.last, i.Kind); len(c.last) > 8 {
		c.last = c.last[len(c.last)-8:]
	}
	in := DefenderInput{Client: client, Score: c.score, Counts: copyCounts(c.counts), LastKinds: append([]string{}, c.last...)}
	alreadyQ := !d.quarantined[client].IsZero()
	d.mu.Unlock()

	if alreadyQ {
		return
	}
	for _, a := range d.dec.Decide(in) {
		d.apply(a)
	}
}

func (d *defender) scoreLocked(client string) int {
	if cs := d.cases[client]; cs != nil {
		return cs.score
	}
	return 0
}

func (d *defender) apply(a Action) {
	if a.Type != "quarantine" { // engine refuses anything but the known tightening action
		d.emit(dec(d, "defender_refused_action", a.Client, "unknown action type: "+a.Type))
		return
	}
	if d.allow(a.Client) {
		d.emit(dec(d, "defender_skipped_allowlisted", a.Client, "client is allowlisted"))
		return
	}
	d.mu.Lock()
	_, already := d.quarantined[a.Client]
	capped, evicted := false, ""
	if !already && len(d.quarantined) >= d.cfg.MaxQuarantined {
		// At the availability floor. Refusing outright lets an attacker pin the
		// table full with cheap throwaway IPs and shield the real client, so
		// instead evict the lowest-scoring held client — but ONLY if this newcomer
		// scores strictly higher. The cap (max held at once) is never exceeded, so
		// the floor still holds; the N slots just keep the N worst offenders.
		newScore := d.scoreLocked(a.Client)
		victim, vscore := "", 0
		for c := range d.quarantined {
			if s := d.scoreLocked(c); victim == "" || s < vscore {
				victim, vscore = c, s
			}
		}
		if victim == "" || newScore <= vscore {
			capped = true
		} else {
			delete(d.quarantined, victim)
			evicted = victim
		}
	}
	var list []string
	if !capped {
		d.quarantined[a.Client] = d.now().Add(time.Duration(d.cfg.TTLMinutes) * time.Minute)
		list = d.sortedLocked()
	}
	d.mu.Unlock()

	if capped {
		d.emit(dec(d, "defender_cap_reached", a.Client, fmt.Sprintf("at max_quarantined=%d; NOT quarantining (availability floor; every held client scores >= this one)", d.cfg.MaxQuarantined)))
		return
	}
	if evicted != "" {
		d.emit(dec(d, "defender_quarantine_evicted", evicted, "evicted (lowest score) to admit a higher-scoring client at cap"))
	}
	d.persist(list)
	d.emit(dec(d, "defender_quarantine", a.Client, a.Reason))
}

// prune expires quarantines (time-based, never attacker-driven) and rewrites
// the set if anything changed.
func (d *defender) prune() {
	now := d.now()
	idle := time.Duration(d.cfg.TTLMinutes) * time.Minute
	d.mu.Lock()
	changed := false
	for c, exp := range d.quarantined {
		if now.After(exp) {
			delete(d.quarantined, c)
			changed = true
		}
	}
	// Reclaim idle case state so the cases map cannot grow without bound from many
	// distinct client IPs (its own slow-memory pressure, separate from quarantine).
	// A currently-quarantined client keeps its case so its score stays meaningful.
	for c, cs := range d.cases {
		if _, q := d.quarantined[c]; !q && !cs.lastSeen.IsZero() && now.Sub(cs.lastSeen) > idle {
			delete(d.cases, c)
		}
	}
	list := d.sortedLocked()
	d.mu.Unlock()
	if changed {
		d.persist(list)
	}
}

func (d *defender) sortedLocked() []string {
	out := make([]string, 0, len(d.quarantined))
	for c := range d.quarantined {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func copyCounts(m map[string]int) map[string]int {
	out := make(map[string]int, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func dec(d *defender, kind, client, reason string) Incident {
	return Incident{Time: d.now(), Service: "defender", Kind: kind, Blocked: true, Detail: reason,
		Requests: []Request{{IP: client}}}
}

// writeQuarantine persists the set atomically so divert never reads a partial file.
func writeQuarantine(path string, clients []string) {
	tmp := path + ".tmp"
	body := ""
	for _, c := range clients {
		body += c + "\n"
	}
	if os.WriteFile(tmp, []byte(body), 0644) == nil {
		os.Rename(tmp, path)
	}
}

func runDefender(p Policy, qfile string, logs []string, batch bool) {
	cfg := DefenderConfig{}
	if p.Defender != nil {
		cfg = *p.Defender
	}
	cfg.defaults()
	var mu sync.Mutex
	enc := jsonEncoder()
	d := newDefender(cfg, stubDecider{cfg.ScoreThreshold},
		func(i Incident) { mu.Lock(); enc(i); mu.Unlock() },
		func(list []string) { writeQuarantine(qfile, list) })

	if batch {
		for _, lf := range logs {
			for _, line := range readLines(lf) {
				if i, ok := parseIncident([]byte(line)); ok {
					d.ingest(i)
				}
			}
		}
		fmt.Fprintf(stderr, "defender(batch): quarantined %d client(s) -> %s\n", len(d.quarantined), qfile)
		return
	}
	ch := make(chan []byte, 256)
	for _, lf := range logs {
		go tail(lf, ch)
	}
	go func() {
		for range time.Tick(30 * time.Second) {
			d.prune()
		}
	}()
	fmt.Fprintf(stderr, "defender(live): watching %d source(s); threshold %d, cap %d, ttl %dm\n", len(logs), cfg.ScoreThreshold, cfg.MaxQuarantined, cfg.TTLMinutes)
	for line := range ch {
		if i, ok := parseIncident(line); ok {
			d.ingest(i)
		}
	}
}
