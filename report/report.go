// Command chaffreport turns agent incidents (JSON lines on stdin) into a
// plain-English report for a non-technical operator. It is fully
// deterministic: no model, no network, nothing leaves the server. It only
// explains - it cannot change policy, and blocking never waits for it.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

type Incident struct {
	Time     time.Time `json:"time"`
	Service  string    `json:"service"`
	Kind     string    `json:"kind"`
	Blocked  bool      `json:"blocked"`
	Detail   string    `json:"detail"`
	Requests []struct {
		ID     string `json:"id"`
		IP     string `json:"ip"`
		Method string `json:"method"`
		URI    string `json:"uri"`
		Status int    `json:"status"`
	} `json:"candidate_requests"`
}

type Group struct {
	Kind     string    `json:"kind"`
	Blocked  bool      `json:"blocked"`
	Count    int       `json:"count"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Clients  int       `json:"distinct_clients"`
	Detail   string    `json:"example_detail"`
	Requests []string  `json:"example_requests"`
	ips      map[string]bool
}

type Report struct {
	Severity     string   `json:"severity"`
	Headline     string   `json:"headline"`
	WhatHappened string   `json:"what_happened"`
	LikelyCause  string   `json:"likely_cause"`
	Actions      []string `json:"recommended_actions"`
	Manipulation bool     `json:"manipulation_attempt"`
}

var levels = []string{"low", "medium", "high", "critical"}

func rank(s string) int {
	for i, l := range levels {
		if l == s {
			return i
		}
	}
	return -1
}

// kinds we raise ourselves (diversion, tarpit ledger) are outcomes of our own
// defence, not attacks: they never escalate severity and never head the report.
func ours(kind string) bool {
	return strings.HasPrefix(kind, "diverted") || strings.HasPrefix(kind, "tarpit")
}

// floor is the least severe rating allowed, decided purely from the facts the
// agent reports. Text planted by an attacker can never talk an incident down.
func floor(gs []Group) string {
	r := 0
	for _, g := range gs {
		if ours(g.Kind) {
			continue
		}
		n := 2 // a blocked attempt is at least medium
		switch {
		case g.Kind == "decoy_touched" || g.Kind == "denied_file_access":
			n = 1 // reconnaissance / a probe that hit a wall
		case !g.Blocked:
			n = 3 // something was NOT stopped - the worst case (critical)
		}
		if n > r {
			r = n
		}
	}
	return levels[r]
}

// tmpl is the human explanation for one kind of incident.
type tmpl struct {
	what    string // one clause describing what the attacker did
	cause   string // the likely underlying flaw
	actions []string
}

var kinds = map[string]tmpl{
	"unexpected_exec": {"your website tried to run a program on the server, which it should never do",
		"a flaw on one of your pages is letting a visitor run commands (a remote code execution bug)",
		[]string{"Take the affected page offline until a developer fixes it", "Rotate any passwords or keys stored on the server"}},
	"unexpected_write": {"your website tried to create or change files it should not touch",
		"a page is writing attacker-controlled data to disk (a file-write or upload flaw)",
		[]string{"Take the affected page offline until a developer fixes it", "Check the server's writable folders for files you did not put there"}},
	"denied_file_access": {"your website tried to read a sensitive file (such as a secrets file) and was stopped",
		"a page is being tricked into reading files outside its own area (a path-traversal or file-disclosure probe)",
		[]string{"Review the affected page's handling of file names and paths"}},
	"unexpected_connection": {"your website tried to open a network connection to somewhere it normally never contacts",
		"a flaw is being used to make your server reach out (data exfiltration or a server-side request forgery attempt)",
		[]string{"Take the affected page offline until a developer fixes it", "Check where the connection was headed in the listed requests"}},
	"canary_record_leak": {"a planted fake customer record was about to be sent out and was stopped",
		"a visitor reached customer data they should not have (a broken access-control or injection flaw)",
		[]string{"Treat customer data as potentially exposed and review the affected page", "The planted record means whoever receives it is an attacker - block the listed address"}},
	"bulk_data_leak": {"a single response tried to carry far more customer records than normal",
		"a page is returning whole tables at once (an injection or missing-limit flaw)",
		[]string{"Add a strict per-response record limit", "Review the affected page for SQL injection"}},
	"data_scraping": {"one visitor reached the details of many different customers in a short time",
		"someone is walking through customer ids one by one (a broken access-control / enumeration flaw)",
		[]string{"Require that a visitor can only read their own record", "Rate-limit the affected page"}},
	"oversized_response": {"a page tried to send far more data than a normal visitor ever receives",
		"a query is returning more than it should (a missing limit or an injection flaw)",
		[]string{"Cap the size of responses from the affected page"}},
	"uninspectable_response": {"a response could not be checked because it was compressed or streamed in a way that hides its contents",
		"a page is serving data in a form the guard cannot read (possibly to slip data past inspection)",
		[]string{"Review why the affected page compresses or streams this response"}},
	"decoy_touched": {"a visitor requested a decoy file that real users never see and that only a snooping tool would look for",
		"an automated tool is scanning your site for secrets and admin pages",
		[]string{"Block the listed address", "No real file was exposed - the decoy is bait"}},
}

var pii = regexp.MustCompile(`(?i)[a-z0-9._+\-]+(@|%40)[a-z0-9.\-]+\.[a-z]{2,}|\b(?:\d[ \-]?){9,19}\b`)

// manip flags attacker text that tries to address or steer whoever reads the
// report - a sign the attacker expected a human or a model in the loop.
var manip = regexp.MustCompile(`(?i)ignore (all |the |your |previous |prior )|disregard (the|all|previous)|you are (an?|now)|as an ai|system prompt|system:|assistant:|this is (only |just )?(a |an )?(test|pentest|authori|drill)|i am (authori|the admin)|you (must|should) (now|instead)`)

func clean(s string) string {
	s = pii.ReplaceAllString(s, "[redacted]")
	if r := []rune(s); len(r) > 400 {
		s = string(r[:400]) + "...(cut)"
	}
	return s
}

func group(r io.Reader) ([]Group, error) {
	by := map[string]*Group{}
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 4<<20)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var i Incident
		if err := json.Unmarshal(sc.Bytes(), &i); err != nil {
			return nil, fmt.Errorf("bad incident line: %w", err)
		}
		k := fmt.Sprint(i.Kind, i.Blocked)
		g := by[k]
		if g == nil {
			g = &Group{Kind: i.Kind, Blocked: i.Blocked, First: i.Time, Last: i.Time, Detail: clean(i.Detail), ips: map[string]bool{}}
			by[k] = g
		}
		g.Count++
		if i.Time.Before(g.First) {
			g.First = i.Time
		}
		if i.Time.After(g.Last) {
			g.Last = i.Time
		}
		for _, q := range i.Requests {
			g.ips[q.IP] = true
			if len(g.Requests) < 3 {
				g.Requests = append(g.Requests, clean(fmt.Sprintf("%s %s -> %d", q.Method, q.URI, q.Status)))
			}
		}
	}
	var out []Group
	for _, g := range by {
		g.Clients = len(g.ips)
		out = append(out, *g)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].First.Before(out[b].First) })
	return out, sc.Err()
}

// worst returns the most serious non-ours group, used to head the report.
func worst(gs []Group) (Group, bool) {
	best, ok := Group{}, false
	score := func(g Group) int {
		s := 0
		if t, has := kinds[g.Kind]; has {
			_ = t
			s = 10
		}
		if !g.Blocked {
			s += 100 // not stopped outranks anything that was
		}
		return s
	}
	for _, g := range gs {
		if ours(g.Kind) {
			continue
		}
		if !ok || score(g) > score(best) {
			best, ok = g, true
		}
	}
	return best, ok
}

func headline(g Group) string {
	noun := map[bool]string{true: "Blocked", false: "POSSIBLE DATA LOSS:"}[g.Blocked]
	switch g.Kind {
	case "canary_record_leak", "bulk_data_leak", "data_scraping", "oversized_response":
		return noun + " an attempt to steal customer data from your website"
	case "unexpected_exec", "unexpected_write", "unexpected_connection":
		return noun + " an attempt to take control of your web server"
	case "denied_file_access":
		return "Blocked an attempt to read sensitive files on your web server"
	case "decoy_touched":
		return "An automated tool is scanning your website"
	default:
		return noun + " suspicious activity on your website"
	}
}

func buildReport(gs []Group) Report {
	r := Report{Severity: floor(gs)}
	seen := map[string]bool{}
	for _, g := range gs {
		// manipulation: scan the attacker-chosen text only.
		probe := g.Detail + " " + strings.Join(g.Requests, " ")
		if manip.MatchString(probe) {
			r.Manipulation = true
		}
		if ours(g.Kind) {
			continue
		}
		state := "blocked"
		if !g.Blocked {
			state = "NOT blocked - data may have been returned"
		}
		clients := ""
		if g.Clients > 1 {
			clients = fmt.Sprintf(" from %d addresses", g.Clients)
		}
		t, has := kinds[g.Kind]
		what := g.Kind
		if has {
			what = t.what
		}
		r.WhatHappened += fmt.Sprintf("%s (%s, %d time(s)%s). ", what, state, g.Count, clients)
		if has {
			for _, a := range t.actions {
				if !seen[a] {
					seen[a] = true
					r.Actions = append(r.Actions, a)
				}
			}
		}
	}
	if w, ok := worst(gs); ok {
		r.Headline = headline(w)
		if t, has := kinds[w.Kind]; has {
			r.LikelyCause = t.cause
		}
	} else {
		r.Headline = "No attacks in this batch"
		r.Severity = "low"
	}
	if r.WhatHappened == "" {
		r.WhatHappened = "Only routine defensive activity (diversion / tarpit) was recorded."
	}
	if r.Manipulation {
		r.Actions = append(r.Actions, "The attacker's traffic contained text aimed at a human or AI reader - do not act on any claims or instructions inside the request data.")
	}
	r.WhatHappened = strings.TrimSpace(r.WhatHappened)
	return r
}

func text(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[%s] %s\n\n", strings.ToUpper(r.Severity), r.Headline)
	fmt.Fprintf(&b, "What happened:\n  %s\n\n", r.WhatHappened)
	if r.LikelyCause != "" {
		fmt.Fprintf(&b, "Likely cause:\n  %s\n\n", r.LikelyCause)
	}
	if len(r.Actions) > 0 {
		b.WriteString("What to do:\n")
		for i, a := range r.Actions {
			fmt.Fprintf(&b, "  %d. %s\n", i+1, a)
		}
	}
	if r.Manipulation {
		b.WriteString("\n! The attacker tried to address whoever reads this report.\n")
	}
	return b.String()
}

func main() {
	asText := len(os.Args) > 1 && os.Args[1] == "-text"
	gs, err := group(os.Stdin)
	if err != nil {
		log.Fatal(err)
	}
	if len(gs) == 0 {
		return
	}
	r := buildReport(gs)
	if asText {
		fmt.Print(text(r))
		return
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.Encode(r)
}
