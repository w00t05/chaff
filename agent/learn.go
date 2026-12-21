package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// freshSeed returns a random per-install seed so every learned deployment has
// its own honeytokens, maze vocabulary and timing - no two installs share a
// fingerprint.
func freshSeed() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "" // empty => agent derives one from host+service at runtime
	}
	return hex.EncodeToString(b[:])
}

// Route is one learned endpoint: enough to clone it convincingly.
type Route struct {
	Path        string   `json:"path"`
	Methods     []string `json:"methods"`
	ContentType string   `json:"content_type,omitempty"`
	Statuses    []int    `json:"statuses,omitempty"`
	Params      []string `json:"params,omitempty"`
	Hits        int      `json:"hits"`
}

// HoneyProfile lets the honeypot mirror the real site it was dropped next to,
// instead of a hardcoded shape - the strongest anti-fingerprint measure.
type HoneyProfile struct {
	Service string  `json:"service"`
	Stack   string  `json:"stack"`
	Routes  []Route `json:"routes"`
}

var (
	secretNames   = []string{".env", "id_rsa", "credentials", ".htpasswd", ".git/config"}
	secretExts    = map[string]bool{".pem": true, ".key": true, ".p12": true, ".pfx": true, ".keystore": true, ".jks": true}
	writableDir   = map[string]bool{"uploads": true, "upload": true, "tmp": true, "temp": true, "cache": true, "var": true, "logs": true, "log": true, "data": true, "sessions": true, "storage": true}
	sensitivePath = []string{"/.env", "/.git", "/admin", "/wp-admin", "/config", "/backup", "/.aws", "/phpmyadmin", "/api/internal"}
)

// learnWebroot reads the files under root: stack, secrets to hide, writable
// dirs the app legitimately needs, and a binary guess. Reads only - nothing
// leaves the box, and secret *values* are never recorded, only their paths.
func learnWebroot(root string) (stack, binary string, secrets, writable []string) {
	var hasPHP, hasNode, hasPy, hasHtaccess bool
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if writableDir[strings.ToLower(name)] {
				writable = append(writable, strings.TrimRight(p, "/")+"/")
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(name))
		switch ext {
		case ".php":
			hasPHP = true
		case ".js", ".mjs", ".ts":
			hasNode = true
		case ".py":
			hasPy = true
		}
		if secretExts[ext] {
			secrets = append(secrets, p)
		}
		for _, sn := range secretNames {
			if strings.HasSuffix(p, sn) {
				secrets = append(secrets, p)
			}
		}
		if name == "package.json" {
			hasNode = true
		}
		if name == ".htaccess" {
			hasHtaccess = true // a strong signal the webroot is served by Apache
		}
		return nil
	})
	switch {
	case hasHtaccess && !hasNode && !hasPy:
		// .htaccess + no app server => served directly by Apache (mod_php or static);
		// the process to sandbox is Apache itself, not php-fpm/nginx.
		stack, binary = "apache", "/usr/sbin/apache2"
	case hasPHP:
		stack, binary = "php", "/usr/bin/php-fpm"
	case hasNode:
		stack, binary = "node", "/usr/bin/node"
	case hasPy:
		stack, binary = "python", "/usr/bin/python3"
	default:
		stack, binary = "static", "/usr/sbin/nginx"
	}
	return stack, binary, dedupe(secrets), dedupe(writable)
}

// learnTraffic tallies the access log (our nginx zd json format) into routes,
// decoys (paths only ever 404 or sensitive-looking), and a per-client volume
// hint used to seed the data limits.
func learnTraffic(logPath string) (routes []Route, decoys []string, clientP95 int, err error) {
	f, err := os.Open(logPath)
	if err != nil {
		return nil, nil, 0, err
	}
	defer f.Close()
	type agg struct {
		methods, params map[string]bool
		statuses        map[int]bool
		ct              string
		hits, non404    int
	}
	by := map[string]*agg{}
	perClient := map[string]int{}
	dec := json.NewDecoder(f)
	for dec.More() {
		var r Request
		if dec.Decode(&r) != nil {
			break
		}
		path := strings.SplitN(r.URI, "?", 2)[0]
		a := by[path]
		if a == nil {
			a = &agg{methods: map[string]bool{}, params: map[string]bool{}, statuses: map[int]bool{}}
			by[path] = a
		}
		a.hits++
		if r.CT != "" {
			a.ct = strings.SplitN(r.CT, ";", 2)[0]
		}
		a.methods[r.Method] = true
		a.statuses[r.Status] = true
		if r.Status != 404 {
			a.non404++
		}
		if q := strings.SplitN(r.URI, "?", 2); len(q) == 2 {
			if vals, e := url.ParseQuery(q[1]); e == nil {
				for k := range vals {
					a.params[k] = true
				}
			}
		}
		perClient[r.IP]++
	}
	for path, a := range by {
		routes = append(routes, Route{Path: path, Methods: keysS(a.methods), Statuses: keysI(a.statuses),
			ContentType: a.ct, Params: keysS(a.params), Hits: a.hits})
		// A path only ever 404, or sensitive-looking and rarely/never legitimately used, is a decoy.
		if a.non404 == 0 || (looksSensitive(path) && a.non404 == 0) {
			decoys = append(decoys, path)
		}
	}
	for _, p := range sensitivePath { // always offer a few standard decoys
		if _, seen := by[p]; !seen {
			decoys = append(decoys, p)
		}
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].Hits > routes[j].Hits })
	if len(routes) > 200 {
		routes = routes[:200]
	}
	counts := make([]int, 0, len(perClient))
	for _, c := range perClient {
		counts = append(counts, c)
	}
	sort.Ints(counts)
	if len(counts) > 0 {
		clientP95 = counts[(len(counts)*95)/100]
	}
	return routes, dedupe(decoys), clientP95, nil
}

func looksSensitive(p string) bool {
	for _, s := range sensitivePath {
		if strings.HasPrefix(p, s) {
			return true
		}
	}
	return false
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func learn(webroot, outdir, accessLog string) error {
	service := filepath.Base(strings.TrimRight(webroot, "/"))
	stack, binary, secrets, writable := learnWebroot(webroot)

	var routes []Route
	var decoys []string
	p95 := 0
	notes := []string{"mode=monitor until you review this (a compromised site can poison what is learned)"}
	if accessLog != "" {
		var err error
		routes, decoys, p95, err = learnTraffic(accessLog)
		if err != nil {
			notes = append(notes, "no access log read: "+err.Error())
		}
	} else {
		notes = append(notes, "no access log given: routes/decoys/limits are defaults - supply traffic to learn them")
	}

	if len(writable) == 0 {
		writable = []string{"/dev/null"}
	}
	hide := append([]string{}, secrets...)
	hide = append(hide, "/etc/passwd", "/etc/shadow", "/etc/ssh") // baseline, always

	pol := Policy{
		Service: service, Binary: binary, Mode: "monitor", Seed: freshSeed(),
		AllowExec: []string{}, AllowWrite: writable, AllowConnect: []string{"127.0.0.0/8"},
		HidePaths: hide, Decoys: decoys,
		Data: DataPolicy{
			MaxPerResponse:    10,
			MaxPerClient:      clamp(p95*2, 20, 2000),
			WindowMinutes:     10,
			LockdownPerClient: 3,
		},
		Tarpit: func() *TarpitConfig { tc := &TarpitConfig{Enabled: true}; tc.defaults(); return tc }(),
	}
	// data limits need response-body sampling to be exact; flag that honestly.
	notes = append(notes, "data.max_per_client seeded from observed traffic volume; tune with response sampling before enforce")

	prof := HoneyProfile{Service: service, Stack: stack, Routes: routes}

	if err := os.MkdirAll(outdir, 0755); err != nil {
		return err
	}
	py, err := yaml.Marshal(pol)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outdir, "policy.yaml"), py, 0644); err != nil {
		return err
	}
	pj, _ := json.MarshalIndent(prof, "", "  ")
	if err := os.WriteFile(filepath.Join(outdir, "honeypot-profile.json"), pj, 0644); err != nil {
		return err
	}

	fmt.Fprintf(stderr, "learned service=%q stack=%s\n", service, stack)
	fmt.Fprintf(stderr, "  secrets to hide : %d (%s)\n", len(secrets), strings.Join(secrets, ", "))
	fmt.Fprintf(stderr, "  writable dirs   : %v\n", writable)
	fmt.Fprintf(stderr, "  routes learned  : %d   decoys: %d   per-client p95: %d\n", len(routes), len(decoys), p95)
	for _, n := range notes {
		fmt.Fprintf(stderr, "  REVIEW: %s\n", n)
	}
	fmt.Fprintf(stderr, "wrote %s/policy.yaml and %s/honeypot-profile.json\n", outdir, outdir)
	return nil
}

// --- small helpers ---
func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
func keysS(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
func keysI(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

func loadProfile(path string) (*HoneyProfile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p HoneyProfile
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, err
	}
	return &p, nil
}
