package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// DataPolicy limits how much personal data may leave in responses.
type DataPolicy struct {
	MaxPerResponse int `yaml:"max_per_response"` // distinct records in one response
	MaxPerClient   int `yaml:"max_per_client"`   // distinct records per client per window
	WindowMinutes  int `yaml:"window_minutes"`
	// RouteBytes caps body size per path: encoding cannot hide volume.
	RouteBytes map[string]int `yaml:"route_bytes"`
	// LockdownPerClient replaces MaxPerClient for one window after a canary leaks.
	LockdownPerClient int      `yaml:"lockdown_per_client"`
	Canaries          []string `yaml:"canaries"` // fake customers that no real page ever shows
	// MaxSecretsPerResponse caps credential/secret values (API keys, password
	// hashes, private keys) in one response. 0 (the default) trips on the
	// first; -1 disables the check. Kept separate from MaxPerResponse because
	// one leaked key is already a breach, unlike one extra email. Per-install
	// salt-derived canaries are always added on top of any listed here.
	MaxSecretsPerResponse int `yaml:"max_secrets_per_response"`
}

const maxInspect = 8 << 20

var (
	emailRE = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	cardRE  = regexp.MustCompile(`\b(?:\d[ \-]?){13,19}\b`)
)

func luhn(s string) bool {
	sum, n := 0, 0
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] < '0' || s[i] > '9' {
			continue
		}
		d := int(s[i] - '0')
		if n%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		n++
	}
	return n >= 13 && n <= 19 && sum%10 == 0
}

// findPII returns the distinct identifiers in a body. Values stay in memory
// only: incidents report counts, never the data itself.
func findPII(b []byte) map[string]bool {
	out := map[string]bool{}
	for _, e := range emailRE.FindAll(b, -1) {
		out[strings.ToLower(string(e))] = true
	}
	for _, c := range cardRE.FindAll(b, -1) {
		if luhn(string(c)) {
			out[string(c)] = true
		}
	}
	return out
}

// Secret material almost never belongs in an HTTP response body, so each
// pattern is high-signal: a hit is a near-certain leak, and unlike emails it
// trips at a very low threshold. Raw unsalted hex digests (bare sha256/md5)
// are deliberately NOT matched - they collide with etags, request ids and git
// hashes, so the false positives would be worse than the gap. JWTs are left
// out too: auth endpoints legitimately return them.
type secretPat struct {
	kind string
	re   *regexp.Regexp
}

var secretPats = []secretPat{
	{"private-key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`)},
	{"password-hash", regexp.MustCompile(`\$(?:1|2[aby]?|5|6|y)\$[A-Za-z0-9./]+\$[A-Za-z0-9./]{10,}`)},
	{"password-hash", regexp.MustCompile(`\$argon2(?:id|i|d)\$[A-Za-z0-9+/$,=]{20,}`)},
	{"aws-key", regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)},
	{"stripe-key", regexp.MustCompile(`\b[sr]k_live_[A-Za-z0-9]{16,}\b`)},
	{"sendgrid-key", regexp.MustCompile(`\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b`)},
}

// findSecrets returns the distinct secret/credential values in a body and the
// sorted kinds that matched. Values stay in memory only: incidents report the
// kinds and a count, never the secret itself.
func findSecrets(b []byte) (map[string]bool, string) {
	out := map[string]bool{}
	kinds := map[string]bool{}
	for _, p := range secretPats {
		for _, m := range p.re.FindAll(b, -1) {
			out[string(m)] = true
			kinds[p.kind] = true
		}
	}
	if len(kinds) == 0 {
		return out, ""
	}
	ks := make([]string, 0, len(kinds))
	for k := range kinds {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return out, strings.Join(ks, ", ")
}

type client struct {
	start time.Time
	seen  map[string]bool
}

type Guard struct {
	p        Policy
	fp       Footprint
	b        *Budget // adaptive segmented exfil budget; nil when disabled
	salt     uint64
	mu       sync.Mutex
	clients  map[string]*client
	lockFrom time.Time // lockdown becomes active at (scheduled, jittered)
	lockTo   time.Time // ...and ends at
	now      func() time.Time
	report   func(Incident)
}

// scheduleLockdown arms a tightened per-client limit, but NOT on the request
// that tripped it: it starts after a jittered delay. If lockdown fired on the
// exact request that leaked a canary, an attacker could binary-search which
// record is the canary and learn the trap exists. Delayed + jittered, the
// visible behaviour change is uncorrelated with any single request.
func (g *Guard) scheduleLockdown() {
	now := g.now()
	if now.Before(g.lockTo) { // already pending or active
		return
	}
	r := rand.New(rand.NewSource(int64(g.salt) ^ now.UnixNano()))
	delay := time.Duration(5+r.Intn(40)) * time.Second
	g.lockFrom = now.Add(delay)
	g.lockTo = g.lockFrom.Add(time.Duration(g.p.Data.WindowMinutes) * time.Minute)
}

// check returns why a response must not be sent, or "" when it may.
func (g *Guard) check(who string, body []byte) (kind, detail string) {
	k, d, _ := g.inspect(who, body)
	return k, d
}

// inspect is check plus the count of distinct identifiers found. records>0 with
// an empty kind means the response carried sensitive data and was allowed: the
// signal the exfil budget meters. A blocked response returns records 0.
func (g *Guard) inspect(who string, body []byte) (kind, detail string, records int) {
	d := g.p.Data
	low := bytes.ToLower(body)
	for _, c := range d.Canaries {
		if bytes.Contains(low, bytes.ToLower([]byte(c))) {
			g.mu.Lock()
			g.scheduleLockdown()
			g.mu.Unlock()
			return "canary_record_leak", "a planted fake customer appeared in a response", 0
		}
	}
	pii := findPII(body)
	// Secret material trips at its own low bar (default 0 => the first one).
	// Values under the bar still count toward the per-client scraping limit.
	if d.MaxSecretsPerResponse >= 0 {
		if sset, kinds := findSecrets(body); len(sset) > d.MaxSecretsPerResponse {
			return "secret_material_leak", fmt.Sprintf("%d credential/secret value(s) in one response (limit %d; %s)", len(sset), d.MaxSecretsPerResponse, kinds), 0
		} else {
			for v := range sset {
				pii[v] = true
			}
		}
	}
	if d.MaxPerResponse > 0 && len(pii) > d.MaxPerResponse {
		return "bulk_data_leak", fmt.Sprintf("%d personal identifiers in one response (limit %d)", len(pii), d.MaxPerResponse), 0
	}
	if d.MaxPerClient <= 0 || len(pii) == 0 {
		return "", "", len(pii)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now, win := g.now(), time.Duration(d.WindowMinutes)*time.Minute
	limit := d.MaxPerClient
	if d.LockdownPerClient > 0 && !now.Before(g.lockFrom) && now.Before(g.lockTo) {
		limit = d.LockdownPerClient
	}
	for k, c := range g.clients {
		if now.Sub(c.start) > win {
			delete(g.clients, k)
		}
	}
	c := g.clients[who]
	if c == nil {
		c = &client{now, map[string]bool{}}
		g.clients[who] = c
	}
	fresh := 0
	for v := range pii {
		if !c.seen[v] {
			fresh++
		}
	}
	if fresh > 0 && len(c.seen)+fresh > limit {
		return "data_scraping", fmt.Sprintf("one client reached %d different identifiers (limit %d in %d min)", len(c.seen)+fresh, limit, d.WindowMinutes), 0
	}
	for v := range pii {
		c.seen[v] = true
	}
	return "", "", len(pii)
}

// synthRecord builds one believable fabricated record for the request, reusing
// the honeypot's generator. Bulk shapes are collapsed to a single record so the
// synthetic reply never itself looks like a dump. Returns ok=false for a path
// with no plausible fake, so the caller falls back to the neutral block body.
func synthRecord(r *http.Request) (string, []byte, bool) {
	ct, value, raw, known := fakeResponse(r.URL.Path, r.URL.RawQuery)
	if !known {
		return "", nil, false
	}
	if raw != nil {
		return ct, raw, true
	}
	if s, ok := value.([]map[string]any); ok && len(s) > 0 {
		value = s[0]
	}
	b, err := json.Marshal(value)
	if err != nil {
		return "", nil, false
	}
	return ct, b, true
}

func (g *Guard) handler(target *url.URL) http.Handler {
	rp := httputil.NewSingleHostReverseProxy(target)
	base := rp.Director
	rp.Director = func(r *http.Request) {
		base(r)
		r.Header.Del("Accept-Encoding") // the app must answer uncompressed so we can read it
		r.Header.Del("Range")           // partial replies would split a record past the scanner
	}
	rp.Transport = &http.Transport{DisableCompression: true, MaxIdleConnsPerHost: 64}
	rp.ModifyResponse = func(res *http.Response) error {
		body, err := io.ReadAll(io.LimitReader(res.Body, maxInspect+1))
		res.Body.Close()
		if err != nil {
			return err
		}
		r := res.Request
		kind, detail, records := "", "", 0
		if enc := res.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
			kind, detail = "uninspectable_response", "encoded response: "+enc
		} else if len(body) > maxInspect {
			kind, detail = "uninspectable_response", "response too large to inspect"
		} else if max := g.p.Data.RouteBytes[r.URL.Path]; max > 0 && len(body) > max {
			kind, detail = "oversized_response", fmt.Sprintf("%d bytes from a page limited to %d", len(body), max)
		} else {
			hdr, _ := json.Marshal(res.Header) // headers can carry data out too
			kind, detail, records = g.inspect(clientIP(r), append(append([]byte{}, body...), hdr...))
		}
		// A record-bearing response that passed the fixed limits is metered
		// against the adaptive segmented budget: the only thing that catches a
		// distributed low-and-slow scrape no single client limit would see.
		if kind == "" && records > 0 && g.b != nil {
			if dim, ok := g.b.admit(r, clientIP(r), g.b.recordKey(r)); !ok {
				kind, detail = dim, "distinct-record egress over the adaptive budget ("+strings.TrimPrefix(dim, "exfil_budget_")+" segment)"
			}
		}
		if kind != "" {
			block := g.p.Mode == "enforce"
			// on_breach: report means meter and alarm but never block, even in
			// enforce mode (the dry-run path while a budget is being tuned).
			if g.b != nil && g.b.cfg.OnBreach == "report" && strings.HasPrefix(kind, "exfil_budget_") {
				block = false
			}
			g.report(Incident{Time: g.now(), Service: g.p.Service, Kind: kind, Blocked: block, Detail: detail,
				Requests: []Request{{ID: r.Header.Get("X-Request-Id"), IP: clientIP(r), Method: r.Method, URI: r.URL.RequestURI(), Status: res.StatusCode}}})
			if block {
				// A budget breach under on_breach:honeypot fails toward SYNTHETIC:
				// serve one believable fabricated record so the attacker cannot tell
				// real data from the point the budget tripped. Everything else (and
				// a breach we cannot synthesize for) gets the neutral block body.
				// Preserve the origin's own Server header so the block/synthetic
				// reply is indistinguishable at the wire from a normal response
				// (a missing or different Server on a 404 is a fingerprint).
				srv := res.Header.Get("Server")
				if sct, sbody, ok := synthRecord(r); ok && strings.HasPrefix(kind, "exfil_budget_") && g.b != nil && g.b.cfg.OnBreach == "honeypot" {
					body = sbody
					res.StatusCode, res.Status = 200, "200 OK"
					res.Header = http.Header{"Content-Type": {sct}}
				} else {
					body = g.fp.BlockBody
					st := g.fp.BlockStatus
					res.StatusCode, res.Status = st, fmt.Sprintf("%d %s", st, http.StatusText(st))
					res.Header = http.Header{"Content-Type": {g.fp.BlockCT}}
				}
				if srv != "" {
					res.Header.Set("Server", srv)
				}
			} else if len(body) > maxInspect {
				return fmt.Errorf("response exceeds inspection limit")
			}
		}
		res.Body = io.NopCloser(bytes.NewReader(body))
		res.ContentLength = int64(len(body))
		res.TransferEncoding = nil
		res.Header.Set("Content-Length", fmt.Sprint(len(body)))
		return nil
	}
	return rp
}

// serveGuard is a front-agnostic inline reverse proxy. In the default sidecar
// mode it binds loopback only and trusts the configured real-IP header, which a
// trusted front (nginx, Caddy, HAProxy, an LB, ...) must set. In edge mode
// (frontend.edge) it may bind a public address and uses the socket RemoteAddr.
func serveGuard(p Policy, listen, target string) {
	setFrontend(p)
	host, _, err := net.SplitHostPort(listen)
	// Sidecar is the default and the safe one: the guard binds loopback so only a
	// trusted same-host front can reach it. A declared topology (edge, or an LB
	// whose real-IP header we trust) lets the operator bind a routable address.
	if !frontend.Edge && !frontend.ProxyProtocol && frontend.ClientIPHeader == "" {
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
			log.Fatal("guard must listen on loopback in sidecar mode; set frontend.edge: true (edge), frontend.proxy_protocol: true (NLB) or frontend.client_ip_header (LB) to bind a routable address")
		}
	}
	u, err := url.Parse(target)
	if err != nil {
		log.Fatal(err)
	}
	salt := saltOf(p)
	// Always watch for this install's salt-derived canaries, on top of any the
	// policy lists. They are unique per deployment, so a canary learned from
	// one CHAFF install reveals nothing about the next.
	p.Data.Canaries = append(append([]string{}, p.Data.Canaries...), genCanaries(salt)...)
	var mu sync.Mutex
	enc := json.NewEncoder(os.Stdout)
	g := &Guard{p: p, fp: footprintOf(p), b: newBudget(p, time.Now), salt: salt, clients: map[string]*client{}, now: time.Now, report: func(i Incident) { mu.Lock(); enc.Encode(i); mu.Unlock() }}
	srv := &http.Server{Addr: listen, Handler: g.handler(u), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(serveFront(srv))
}
