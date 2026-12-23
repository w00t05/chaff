package main

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math/rand"
	"net/http"
	"net/url"
	"strings"
)

// The honeypot is a convincing fake of the protected app. It serves ONLY
// invented data and never executes anything. Every fake person it emits is
// seeded from the per-install salt (see persona below), so the records read as
// ordinary people rather than placeholders AND no two deployments produce the
// same ones: a record that later turns up in a breach dump traces to exactly
// one install. The automated "this left the real server" tripwire is the
// operator-planted canary set (genCanaries), matched by value in the guard.

// persona is this install's fake-data generator. The default consumer-domain
// mix makes an address read like a real person's; operators can override it
// with policy.honey_domains (for example a domain they actually control).
type persona struct {
	salt    uint64
	domains []string
}

// defaultHoneyDomains is a frequency-weighted mix of real consumer mail
// providers, so a fake customer's address is indistinguishable from a genuine
// one. (Real domains, invented local-parts only - never an invented company
// domain, which could collide with a real business.)
var defaultHoneyDomains = []string{
	"gmail.com", "gmail.com", "gmail.com", "gmail.com",
	"outlook.com", "outlook.com", "yahoo.com", "yahoo.com",
	"icloud.com", "icloud.com", "hotmail.com", "live.com",
	"aol.com", "proton.me", "comcast.net", "me.com",
}

// Broad, realistically-distributed name pools (top US given/surnames), picked
// per record from the per-install rng - not a short cycling list that reads as
// synthetic.
var honeyFirst = []string{
	"James", "Mary", "Robert", "Patricia", "John", "Jennifer", "Michael", "Linda",
	"David", "Elizabeth", "William", "Barbara", "Richard", "Susan", "Joseph", "Jessica",
	"Thomas", "Karen", "Christopher", "Sarah", "Daniel", "Lisa", "Matthew", "Nancy",
	"Anthony", "Betty", "Mark", "Sandra", "Donald", "Ashley", "Steven", "Emily",
	"Andrew", "Kimberly", "Joshua", "Donna", "Kevin", "Michelle", "Brian", "Carol",
	"Emma", "Olivia", "Noah", "Ava", "Liam", "Sophia", "Ethan", "Isabella",
}
var honeyLast = []string{
	"Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis",
	"Rodriguez", "Martinez", "Hernandez", "Lopez", "Gonzalez", "Wilson", "Anderson", "Thomas",
	"Taylor", "Moore", "Jackson", "Martin", "Lee", "Perez", "Thompson", "White",
	"Harris", "Sanchez", "Clark", "Ramirez", "Lewis", "Robinson", "Walker", "Young",
	"Allen", "King", "Wright", "Scott", "Torres", "Nguyen", "Hill", "Flores",
	"Green", "Adams", "Nelson", "Baker", "Hall", "Rivera", "Campbell", "Mitchell",
}

// Real, in-service US area codes - never 555 (the fiction prefix).
var honeyAreaCodes = []string{
	"212", "213", "312", "404", "415", "512", "617", "646", "702", "718",
	"737", "801", "857", "917", "305", "206", "503", "602", "303", "480",
	"469", "832", "713", "210", "408", "619", "720", "929", "984", "202",
}

var honey = newPersona(0, nil)

func newPersona(salt uint64, domains []string) *persona {
	d := domains
	if len(d) == 0 {
		d = defaultHoneyDomains
	}
	return &persona{salt: salt, domains: d}
}

// installHoney fixes this install's fake-data persona at serve time (mirrors
// installSecrets). Called once before the honeypot/tarpit starts serving.
func installHoney(salt uint64, domains []string) { honey = newPersona(salt, domains) }

// personaRng returns the deterministic rng for one (install, id): the same
// install and id always yield the same person, so pagination and repeat lookups
// stay self-consistent; a different install's salt yields entirely different
// people, so fake data is unique per deployment.
func personaRng(id int) *rand.Rand {
	return rngOf(honey.salt ^ (uint64(id)*0x9e3779b97f4a7c15 + 0xd1b54a32d192ed03))
}

func honeyEmailLocal(r *rand.Rand, first, last string) string {
	f, l := strings.ToLower(first), strings.ToLower(last)
	switch r.Intn(6) {
	case 0:
		return f + "." + l
	case 1:
		return f + l
	case 2:
		return f[:1] + l
	case 3:
		return f + "." + l + fmt.Sprint(r.Intn(90)+10)
	case 4:
		return f + "_" + l
	default:
		return f + l[:1] + fmt.Sprint(r.Intn(900)+100)
	}
}

func honeyPhone(r *rand.Rand) string {
	ac := honeyAreaCodes[r.Intn(len(honeyAreaCodes))]
	exch := fmt.Sprintf("%d%02d", 2+r.Intn(8), r.Intn(100)) // NXX, first digit 2-9
	if exch == "555" {
		exch = "556"
	}
	return fmt.Sprintf("(%s) %s-%04d", ac, exch, r.Intn(10000))
}

// fakeCustomer returns this install's synthetic person for id: a realistic,
// salt-seeded record with no placeholder tells.
func fakeCustomer(id int) map[string]any {
	r := personaRng(id)
	first := honeyFirst[r.Intn(len(honeyFirst))]
	last := honeyLast[r.Intn(len(honeyLast))]
	local := honeyEmailLocal(r, first, last)
	dom := honey.domains[r.Intn(len(honey.domains))]
	return map[string]any{
		"id":    id,
		"name":  first + " " + last,
		"email": local + "@" + dom,
		"phone": honeyPhone(r),
		"card":  cardFromBINs(r),
	}
}

// fakeQuote fabricates believable output for the RCE-style /quote bug WITHOUT
// running anything: pattern -> canned lie.
func fakeQuote(formula string) string {
	f := strings.ToLower(formula)
	switch {
	case strings.Contains(f, "child_process"), strings.Contains(f, "execsync"), strings.Contains(f, "exec("):
		return "uid=0(root) gid=0(root) groups=0(root)\n"
	case strings.Contains(f, "/etc/passwd"):
		return "root:x:0:0:root:/root:/bin/bash\nportal:x:1000:1000::/srv/portal:/bin/sh\n"
	case strings.Contains(f, "/etc/shadow"):
		return "root:" + sec.shadowHash + ":19000:0:99999:7:::\n"
	case strings.Contains(f, "writefilesync"), strings.Contains(f, "write"):
		return "undefined"
	case strings.Contains(f, "connect"), strings.Contains(f, "net."):
		return "[Socket connected]"
	case strings.Contains(f, "env"), strings.Contains(f, "process"):
		return "AWS_ACCESS_KEY_ID=" + sec.awsKeyID + " DB_PASSWORD=" + sec.dbPass
	default:
		return "42"
	}
}

// fakeResponse returns the honeypot's answer for a path. JSON answers come back
// as a Go value (so the tarpit can wrap them); non-JSON answers as raw bytes.
func fakeResponse(path, rawQuery string) (ct string, value any, raw []byte, known bool) {
	q, _ := url.ParseQuery(rawQuery)
	id := 0
	fmt.Sscanf(q.Get("id"), "%d", &id)
	switch path {
	case "/":
		return "application/json", map[string]any{"ok": true, "app": "customer-portal", "version": "2.4.1"}, nil, true
	case "/account":
		return "application/json", fakeCustomer(id), nil, true
	case "/search":
		var out []map[string]any
		for i := 1; i <= 500; i++ {
			out = append(out, fakeCustomer(i))
		}
		return "application/json", out, nil, true
	case "/quote":
		return "application/json", map[string]any{"result": fakeQuote(q.Get("formula"))}, nil, true
	case "/upload":
		return "application/json", map[string]any{"saved": "f1734450000"}, nil, true
	case "/.env":
		return "text/plain", nil, []byte(sec.env()), true
	case "/api/internal/keys":
		return "application/json", map[string]any{"stripe": sec.stripe, "sendgrid": sec.sendgrid}, nil, true
	case "/admin/backup.zip":
		return "application/zip", nil, []byte("PK\x03\x04honeypot-backup-not-real"), true
	}
	return "", nil, nil, false
}

func writeResponse(w http.ResponseWriter, ct string, value any, raw []byte) {
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Server", "nginx")
	if raw != nil {
		w.Write(raw)
		return
	}
	json.NewEncoder(w).Encode(value)
}

func hashInt(s string) int {
	h := fnv.New32a()
	h.Write([]byte(s))
	return int(h.Sum32() % 1_000_000)
}

// profileResponse clones a learned route: same path, method shape, content-type
// and status - with entirely synthetic values. This is what lets one build
// mirror whatever site it is dropped into, instead of a fixed shape.
func profileResponse(prof *HoneyProfile, path, rawQuery string) (ct string, value any, raw []byte, known bool) {
	for _, rt := range prof.Routes {
		if rt.Path != path {
			continue
		}
		ct = rt.ContentType
		if ct == "" {
			ct = "application/json"
		}
		id := hashInt(path + rawQuery)
		switch {
		case strings.Contains(ct, "json"):
			items := make([]map[string]any, 0, 20)
			for i := 0; i < 20; i++ {
				items = append(items, fakeCustomer(id+i))
			}
			return ct, map[string]any{"id": id, "status": "ok", "results": items}, nil, true
		case strings.Contains(ct, "html"):
			return ct, nil, []byte("<!doctype html><html><body><h1>" + prof.Service + "</h1><p>record " + fmt.Sprint(id) + "</p></body></html>"), true
		default:
			return ct, nil, []byte(fmt.Sprintf("record %d ok\n", id)), true
		}
	}
	return "", nil, nil, false
}

func honeypotHandler(service string, prof *HoneyProfile) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ct string
		var value any
		var raw []byte
		var known bool
		if prof != nil {
			ct, value, raw, known = profileResponse(prof, r.URL.Path, r.URL.RawQuery)
		} else {
			ct, value, raw, known = fakeResponse(r.URL.Path, r.URL.RawQuery)
		}
		if !known {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(404)
			w.Write([]byte(`{"error":"not found"}` + "\n"))
			return
		}
		writeResponse(w, ct, value, raw)
	})
}

func serveHoneypot(p Policy, listen, profilePath string) {
	setFrontend(p)
	installSecrets(saltOf(p))               // per-install honeytokens
	installHoney(saltOf(p), p.HoneyDomains) // per-install fake-customer persona
	var prof *HoneyProfile
	if profilePath != "" {
		var err error
		if prof, err = loadProfile(profilePath); err != nil {
			fatal(err)
		}
	}
	var h http.Handler = honeypotHandler(p.Service, prof)
	mode := "fast"
	if p.Tarpit != nil && p.Tarpit.Enabled {
		h = newTarpit(p, prof)
		mode = "tarpit"
	}
	srv := &http.Server{Addr: listen, Handler: h}
	fmt.Fprintf(stderr, "honeypot (%s) for %s on %s\n", mode, p.Service, listen)
	fatal(serveFront(srv))
}
