package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"hash/fnv"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// BudgetConfig configures the adaptive segmented exfil budget. It meters
// distinct-record egress per segment (principal / subnet / route / global) and
// clamps a segment whose distinct-rate runs far above the learned baseline for
// its dimension, so the threshold auto-tunes to legitimate demand instead of a
// hand-set volume. See docs/adaptive-exfil-budget.md.
//
// Deterministic by construction: salted record keys, per-segment distinct sets,
// an EWMA of each dimension's baseline, a salt+window-seeded jitter on the
// clamp line, and a min-eviction heavy-hitter cap. (At scale the exact sets swap
// for HyperLogLog and the p99 for a t-digest; the behaviour is identical, the
// memory smaller. This PoC uses exact structures bounded by the cap + the clamp.)
type BudgetConfig struct {
	Enabled           bool     `yaml:"enabled"`
	WindowMinutes     int      `yaml:"window_minutes"`
	Dimensions        []string `yaml:"dimensions"` // subset of: principal subnet route global
	SensitivityK      float64  `yaml:"sensitivity_k"`
	FloorDistinct     int      `yaml:"floor_distinct"`
	CeilingDistinct   int      `yaml:"ceiling_distinct"`
	SubnetV4Prefix    int      `yaml:"subnet_v4_prefix"`
	SubnetV6Prefix    int      `yaml:"subnet_v6_prefix"`
	// EntitledUnmetered frees reads of one's OWN record (principal id == record
	// id). Default true. This is "own-record free", NOT "any authenticated caller
	// free": a sales/support/admin principal reading OTHERS' records is still
	// metered — against its role peer baseline, not the anonymous surface.
	EntitledUnmetered *bool `yaml:"entitled_unmetered"`
	// ExemptPrincipals are substrings matched against a caller's auth material or
	// role that fully exempt it from metering: for known batch/service accounts.
	// Optional; default none. Everything else auto-detects with zero config.
	ExemptPrincipals []string `yaml:"exempt_principals"`
	MaxTrackedPerDim int      `yaml:"max_tracked_per_dimension"`
	WarmupMinutes     int      `yaml:"warmup_minutes"`
	// ThresholdJitter moves the learned clamp line by up to +/-this fraction each
	// window (salt+window seeded), so an attacker cannot pace just under a fixed
	// line. Default 0.15; <=0 disables. The warmup floor is never jittered.
	ThresholdJitter float64 `yaml:"threshold_jitter"`
	OnBreach        string  `yaml:"on_breach"` // honeypot | block | report
}

const (
	// minSegs is how many distinct segment values a dimension must have carried
	// before its cross-segment p99 is trusted. Below it, a single/few-valued
	// dimension (e.g. global) instead learns from its OWN window-over-window rate.
	minSegs   = 20
	ewmaAlpha = 0.3
)

type segStat struct {
	start time.Time
	seen  map[uint64]bool // distinct record keys this window
}

type dimState struct {
	name     string
	segs     map[string]*segStat
	winStart time.Time
	ewmaPeer float64 // EWMA of cross-segment p99 (multi-valued dimensions)
	ewmaSelf float64 // EWMA of this dimension's own aggregate per window (single-valued, e.g. global)
	peakVals int     // most distinct segment values ever seen in one window
	started  time.Time
}

type Budget struct {
	cfg           BudgetConfig
	salt          uint64
	ownRecordFree bool
	exempt        []string
	principalOn   bool
	now           func() time.Time

	mu            sync.Mutex
	dims          map[string]*dimState // static dims: subnet / route / global (anonymous surface)
	principalDims map[string]*dimState // per-role baselines for authenticated callers
}

// newBudget returns nil unless the policy enables the budget, so the guard can
// gate every call on a simple nil check.
func newBudget(p Policy, now func() time.Time) *Budget {
	c := p.Budget
	if c == nil || !c.Enabled {
		return nil
	}
	cfg := *c
	if cfg.WindowMinutes <= 0 {
		cfg.WindowMinutes = 60
	}
	if cfg.SensitivityK <= 0 {
		cfg.SensitivityK = 4
	}
	if cfg.FloorDistinct <= 0 {
		cfg.FloorDistinct = 50
	}
	if cfg.CeilingDistinct <= 0 {
		cfg.CeilingDistinct = 100000
	}
	if cfg.SubnetV4Prefix <= 0 {
		cfg.SubnetV4Prefix = 24
	}
	if cfg.SubnetV6Prefix <= 0 {
		cfg.SubnetV6Prefix = 48
	}
	if cfg.MaxTrackedPerDim <= 0 {
		cfg.MaxTrackedPerDim = 10000
	}
	if cfg.WarmupMinutes <= 0 {
		cfg.WarmupMinutes = 120
	}
	if cfg.ThresholdJitter == 0 {
		cfg.ThresholdJitter = 0.15
	}
	if cfg.OnBreach == "" {
		cfg.OnBreach = "honeypot"
	}
	if len(cfg.Dimensions) == 0 {
		cfg.Dimensions = []string{"principal", "subnet", "route", "global"}
	}
	entitled := true
	if cfg.EntitledUnmetered != nil {
		entitled = *cfg.EntitledUnmetered
	}
	b := &Budget{cfg: cfg, salt: saltOf(p), ownRecordFree: entitled, exempt: cfg.ExemptPrincipals,
		now: now, dims: map[string]*dimState{}, principalDims: map[string]*dimState{}}
	for _, d := range cfg.Dimensions {
		if d == "principal" {
			b.principalOn = true // authenticated callers are metered per role, not here
			continue
		}
		b.dims[d] = &dimState{name: d, segs: map[string]*segStat{}, started: now()}
	}
	return b
}

func h64(salt uint64, parts ...string) uint64 {
	h := fnv.New64a()
	var s [8]byte
	binary.LittleEndian.PutUint64(s[:], salt)
	h.Write(s[:])
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return h.Sum64()
}

// recordKey is the salted identity of the record a response is about: the
// request method, path, and sorted query. Ids are kept (they are what varies
// across an enumeration), so distinct records get distinct keys and a re-read
// of the same record collapses to one. Raw values never leave this hash.
func (b *Budget) recordKey(r *http.Request) uint64 {
	q := r.URL.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := []string{r.Method, r.URL.Path}
	for _, k := range keys {
		vs := append([]string{}, q[k]...)
		sort.Strings(vs)
		parts = append(parts, k+"="+strings.Join(vs, ","))
	}
	return h64(b.salt, parts...)
}

func looksID(s string) bool {
	if s == "" {
		return false
	}
	allDigit, hasDigit := true, false
	for _, c := range s {
		if c >= '0' && c <= '9' {
			hasDigit = true
		} else {
			allDigit = false
		}
	}
	switch {
	case allDigit:
		return true
	case len(s) >= 16 && hasDigit: // long opaque token
		return true
	case strings.Count(s, "-") >= 4: // uuid-ish
		return true
	}
	return false
}

// routeTemplate strips id-like path segments so /account/504 and /account/505
// share one route segment but stay distinct records.
func routeTemplate(path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if looksID(s) {
			segs[i] = ":id"
		}
	}
	return strings.Join(segs, "/")
}

func subnetOf(ip string, v4, v6 int) string {
	p := net.ParseIP(ip)
	if p == nil {
		return "noip"
	}
	if p4 := p.To4(); p4 != nil {
		return p4.Mask(net.CIDRMask(v4, 32)).String() + "/" + itoa(v4)
	}
	return p.Mask(net.CIDRMask(v6, 128)).String() + "/" + itoa(v6)
}

// itoa avoids importing strconv for a handful of small conversions.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// principalOf returns the salted identity of the caller and whether the request
// carries an auth signal (a bearer/API-key header, or a session-like cookie).
// Anonymous callers collapse to one "anon" value, so un-entitled bulk access
// concentrates in a single principal segment instead of hiding.
func principalOf(r *http.Request, salt uint64) (string, bool) {
	if a := r.Header.Get("Authorization"); a != "" {
		return "a:" + itoa(int(h64(salt, a))), true
	}
	if a := r.Header.Get("X-Api-Key"); a != "" {
		return "k:" + itoa(int(h64(salt, a))), true
	}
	for _, c := range r.Cookies() {
		n := strings.ToLower(c.Name)
		if strings.Contains(n, "sess") || strings.Contains(n, "sid") || strings.Contains(n, "token") || strings.Contains(n, "auth") {
			return "c:" + itoa(int(h64(salt, c.Value))), true
		}
	}
	return "anon", false
}

func (b *Budget) segValue(dim string, r *http.Request, who string) string {
	switch dim {
	case "global":
		return "all"
	case "subnet":
		return subnetOf(who, b.cfg.SubnetV4Prefix, b.cfg.SubnetV6Prefix)
	case "route":
		return routeTemplate(r.URL.Path)
	case "principal":
		v, _ := principalOf(r, b.salt)
		return v
	}
	return ""
}

func foldEWMA(cur *float64, v float64) {
	if *cur == 0 {
		*cur = v
	} else {
		*cur = ewmaAlpha*v + (1-ewmaAlpha)*(*cur)
	}
}

// baseline returns the learned clamp base for a dimension and whether it is
// trusted yet. A multi-valued dimension compares each segment to the population
// p99 of its peers. A single/few-valued dimension (e.g. global, which has one
// segment) has no peers, so it compares against its OWN window-over-window
// aggregate history — the fix that lets the global backstop clamp below the
// floor and catch a distributed just-under-floor scrape.
func (b *Budget) baseline(dim *dimState, now time.Time) (bool, float64) {
	if now.Sub(dim.started) < time.Duration(b.cfg.WarmupMinutes)*time.Minute {
		return false, 0
	}
	if dim.peakVals >= minSegs && dim.ewmaPeer > 0 {
		return true, dim.ewmaPeer
	}
	if dim.peakVals <= 2 && dim.ewmaSelf > 0 {
		return true, dim.ewmaSelf
	}
	return false, 0
}

// jitterFactor moves the clamp line by +/-ThresholdJitter, deterministically per
// (salt, dimension, window), so the line an attacker would pace just under is a
// moving target they cannot see.
func (b *Budget) jitterFactor(dim string, now time.Time) float64 {
	band := b.cfg.ThresholdJitter
	if band <= 0 {
		return 1
	}
	widx := now.Unix() / int64(b.cfg.WindowMinutes*60)
	r := rngOf(h64(b.salt, dim, itoa(int(widx))))
	return 1 + (r.Float64()*2-1)*band
}

func (b *Budget) clampCeil(t int) int {
	if t < 1 {
		t = 1
	}
	if b.cfg.CeilingDistinct > 0 && t > b.cfg.CeilingDistinct {
		t = b.cfg.CeilingDistinct
	}
	return t
}

// threshold is the current clamp for a dimension's segment. Once a trusted
// baseline exists it is k x baseline, jittered — and MAY fall below the floor,
// which is the point: the floor is only a warmup guard, not a line to hide under.
func (b *Budget) threshold(dim *dimState, now time.Time) int {
	trusted, base := b.baseline(dim, now)
	if !trusted {
		return b.clampCeil(b.cfg.FloorDistinct) // warmup / untrusted: floor only, no jitter
	}
	return b.clampCeil(int(b.cfg.SensitivityK * base * b.jitterFactor(dim.name, now)))
}

func (b *Budget) putSeg(dim *dimState, val string, st *segStat) {
	if b.cfg.MaxTrackedPerDim > 0 && len(dim.segs) >= b.cfg.MaxTrackedPerDim {
		// Evict the lightest segment (Space-Saving-lite). Deterministic: strict
		// min with a value-string tie-break, independent of map order.
		mk, mn := "", -1
		for k, s := range dim.segs {
			if n := len(s.seen); mn < 0 || n < mn || (n == mn && k < mk) {
				mk, mn = k, n
			}
		}
		delete(dim.segs, mk)
	}
	dim.segs[val] = st
}

// rollIfNeeded closes a dimension's window when it elapses: learn its p99 (peer)
// and aggregate (self) into the EWMAs, remember its segment-value count, then
// start a fresh window. Lazy — driven by the next request, so a quiet dimension
// simply holds its last baseline.
func (b *Budget) rollIfNeeded(dim *dimState, now time.Time) {
	if dim.winStart.IsZero() {
		dim.winStart = now
		return
	}
	if now.Sub(dim.winStart) < time.Duration(b.cfg.WindowMinutes)*time.Minute {
		return
	}
	rates := make([]int, 0, len(dim.segs))
	aggregate := 0
	for _, st := range dim.segs {
		n := len(st.seen)
		rates = append(rates, n)
		aggregate += n
	}
	if len(rates) > dim.peakVals {
		dim.peakVals = len(rates)
	}
	if len(rates) > 0 {
		sort.Ints(rates)
		foldEWMA(&dim.ewmaPeer, float64(rates[int(float64(len(rates)-1)*0.99)]))
		foldEWMA(&dim.ewmaSelf, float64(aggregate))
	}
	dim.segs = map[string]*segStat{}
	dim.winStart = now
}

// principal identifies the caller for metering. Everything here auto-detects
// from standard places; no app-specific config is required.
type principal struct {
	seg  string // metering segment: one per principal, role-scoped
	id   string // raw stable id (JWT sub / X-User-Id) for the own-record check; "" if opaque
	role string // peer group (role/scope claim or X-Role header); "" = one default group
	auth bool    // the request carried any auth signal
	raw  string  // raw auth material, for exempt matching
}

func jwtClaims(tok string) map[string]any {
	parts := strings.Split(tok, ".")
	if len(parts) < 2 {
		return nil
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		if b, err = base64.StdEncoding.DecodeString(parts[1]); err != nil {
			return nil
		}
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	return m
}

func claimStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

// principalInfo reads the caller's identity, role and a stable id, treating any
// JWT claims as UNVERIFIED hints used only to pick a peer group — never to grant
// access. Forging a role only changes which baseline you are compared against;
// the aggregate budget and the anomaly of an unfamiliar principal still apply.
func principalInfo(r *http.Request, salt uint64) principal {
	p := principal{role: r.Header.Get("X-User-Role"), id: r.Header.Get("X-User-Id")}
	if p.role == "" {
		p.role = r.Header.Get("X-Role")
	}
	if a := r.Header.Get("Authorization"); a != "" {
		p.auth, p.raw = true, a
		if cl := jwtClaims(strings.TrimPrefix(a, "Bearer ")); cl != nil {
			if p.id == "" {
				p.id = claimStr(cl, "sub", "user_id", "uid")
			}
			if p.role == "" {
				p.role = claimStr(cl, "role", "roles", "scope")
			}
		}
		p.seg = itoa(int(h64(salt, a)))
	} else if k := r.Header.Get("X-Api-Key"); k != "" {
		p.auth, p.raw, p.seg = true, k, itoa(int(h64(salt, k)))
		if p.role == "" {
			p.role = "api"
		}
	} else {
		for _, c := range r.Cookies() {
			n := strings.ToLower(c.Name)
			if strings.Contains(n, "sess") || strings.Contains(n, "sid") || strings.Contains(n, "token") || strings.Contains(n, "auth") {
				p.auth, p.raw, p.seg = true, c.Value, itoa(int(h64(salt, c.Value)))
				break
			}
		}
	}
	if p.seg != "" {
		p.seg = "r:" + p.role + ":" + p.seg
	}
	return p
}

// ownRecord is a zero-config heuristic: the caller's stable id appears as a
// record id in the request path or query (the /account?id=<me> and
// /users/<me> patterns). Unknown ownership is treated as cross-record, so the
// default is safe.
func ownRecord(p principal, r *http.Request) bool {
	if p.id == "" {
		return false
	}
	for _, vs := range r.URL.Query() {
		for _, v := range vs {
			if v == p.id {
				return true
			}
		}
	}
	for _, seg := range strings.Split(r.URL.Path, "/") {
		if seg == p.id {
			return true
		}
	}
	return false
}

func (b *Budget) isExempt(p principal) bool {
	for _, e := range b.exempt {
		if e != "" && (strings.Contains(p.raw, e) || strings.Contains(p.role, e)) {
			return true
		}
	}
	return false
}

// roleDim lazily gives each role its own baseline, so a salesperson is compared
// to salespeople and a customer to customers — power users set their own norm,
// and a compromised account pulling a volume unlike its role stands out.
func (b *Budget) roleDim(role string, now time.Time) *dimState {
	d := b.principalDims[role]
	if d == nil {
		// Cap the number of per-role baselines. Role comes from unverified headers
		// / JWT claims, so an attacker could otherwise mint a fresh role per request
		// and grow this map without bound. Evict the lightest baseline (fewest
		// tracked segments), deterministic tie-break on the role string.
		if cap := b.cfg.MaxTrackedPerDim; cap > 0 && len(b.principalDims) >= cap {
			mk, mn := "", -1
			for k, dd := range b.principalDims {
				if n := len(dd.segs); mn < 0 || n < mn || (n == mn && k < mk) {
					mk, mn = k, n
				}
			}
			delete(b.principalDims, mk)
		}
		d = &dimState{name: "principal", segs: map[string]*segStat{}, started: now}
		b.principalDims[role] = d
	}
	return d
}

func (b *Budget) wouldAdmit(dim *dimState, val string, key uint64, now time.Time) bool {
	st := dim.segs[val]
	if st != nil && st.seen[key] {
		return true // re-read, free
	}
	cur := 0
	if st != nil {
		cur = len(st.seen)
	}
	return cur+1 <= b.threshold(dim, now)
}

func (b *Budget) commit(dim *dimState, val string, key uint64, now time.Time) {
	st := dim.segs[val]
	if st == nil {
		st = &segStat{start: now, seen: map[uint64]bool{}}
		b.putSeg(dim, val, st)
	}
	st.seen[key] = true
}

// admit meters one record-bearing response. It returns ("", true) when the
// record may be served, or (breachDim, false) when a metered segment would
// exceed its adaptive threshold on this NEW distinct record. Re-reads of a
// record already counted this window are always admitted.
//
// Authenticated callers are metered only on their role's principal baseline
// (own-record reads and named service accounts are free); anonymous callers are
// metered on the static dimensions (subnet/route/global). So legitimate power
// users — sales, support — are judged against their peers, never clobbered by
// anonymous-traffic limits, while the anonymous surface stays tight.
func (b *Budget) admit(r *http.Request, who string, key uint64) (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()

	type ref struct {
		dim *dimState
		val string
	}
	var refs []ref

	if p := principalInfo(r, b.salt); p.auth && b.principalOn {
		if b.isExempt(p) || (b.ownRecordFree && ownRecord(p, r)) {
			return "", true
		}
		dim := b.roleDim(p.role, now)
		b.rollIfNeeded(dim, now)
		refs = append(refs, ref{dim, p.seg})
		// Backstop: an authenticated caller is STILL metered against the global
		// aggregate when that dimension is configured, so presenting a (forgeable)
		// auth header + role cannot slip a distributed scrape past the ceiling the
		// global segment exists to catch. Role metering is additional, not a bypass.
		if gd := b.dims["global"]; gd != nil {
			b.rollIfNeeded(gd, now)
			refs = append(refs, ref{gd, b.segValue("global", r, who)})
		}
	} else {
		// Anonymous (or principal metering disabled): the static dimensions.
		for _, dim := range b.dims {
			b.rollIfNeeded(dim, now)
			if val := b.segValue(dim.name, r, who); val != "" {
				refs = append(refs, ref{dim, val})
			}
		}
	}
	for _, rf := range refs { // pass 1: check before committing to any
		if !b.wouldAdmit(rf.dim, rf.val, key, now) {
			return "exfil_budget_" + rf.dim.name, false
		}
	}
	for _, rf := range refs { // pass 2: commit
		b.commit(rf.dim, rf.val, key, now)
	}
	return "", true
}
