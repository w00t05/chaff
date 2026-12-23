package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Divert is the front the web server talks to. Normal clients are proxied to
// the real app (through the data guard); clients the defender has quarantined
// are proxied to the honeypot instead. The defender only ever writes IPs to
// the quarantine file - it never touches live request handling.

type quarantine struct {
	path      string
	mu        sync.RWMutex
	mtime     time.Time
	lastCheck time.Time
	set       map[string]bool
}

func (q *quarantine) reload() {
	// Throttle: this runs on every request, and a stat() per request is wasteful.
	// Check the file's mtime at most a couple of times a second; a new quarantine
	// decision becomes visible within that window.
	q.mu.RLock()
	recent := !q.lastCheck.IsZero() && time.Since(q.lastCheck) < 500*time.Millisecond
	q.mu.RUnlock()
	if recent {
		return
	}
	fi, err := os.Stat(q.path)
	if err != nil {
		return
	}
	q.mu.Lock()
	q.lastCheck = time.Now()
	q.mu.Unlock()
	q.mu.RLock()
	fresh := fi.ModTime().After(q.mtime)
	q.mu.RUnlock()
	if !fresh {
		return
	}
	b, err := os.ReadFile(q.path)
	if err != nil {
		return
	}
	set := map[string]bool{}
	for _, line := range splitLines(b) {
		if ip := net.ParseIP(line); ip != nil {
			set[ip.String()] = true
		}
	}
	q.mu.Lock()
	q.set, q.mtime = set, fi.ModTime()
	q.mu.Unlock()
}

func (q *quarantine) has(ip string) bool {
	q.mu.RLock()
	defer q.mu.RUnlock()
	return q.set[ip]
}

type diverter struct {
	q       *quarantine
	real    http.Handler
	honey   http.Handler
	service string
	mu      sync.Mutex
	seen    map[string]bool
	report  func(Incident)
}

func (d *diverter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.q.reload()
	ip := clientIP(r)
	if d.q.has(ip) {
		d.mu.Lock()
		first := !d.seen[ip]
		d.seen[ip] = true
		d.mu.Unlock()
		if first {
			d.report(Incident{Time: time.Now(), Service: d.service, Kind: "diverted_to_honeypot", Blocked: true,
				Detail:   "quarantined client is now served a fake site",
				Requests: []Request{{IP: ip, Method: r.Method, URI: r.URL.RequestURI()}}})
		}
		d.honey.ServeHTTP(w, r)
		return
	}
	d.real.ServeHTTP(w, r)
}

// FrontendConfig makes the guard independent of any particular reverse proxy.
// Default (sidecar): trust ClientIPHeader (X-Real-IP), which a trusted front
// sets, and the guard binds loopback so only that front can reach it. Behind a
// load balancer, set ClientIPHeader: X-Forwarded-For and the hop count. As the
// internet-facing edge (no front), set edge: true — the guard then uses the
// socket's RemoteAddr and ignores forwarded headers (which a client could spoof)
// and may bind a public address.
type FrontendConfig struct {
	Edge             bool     `yaml:"edge"`
	ClientIPHeader   string   `yaml:"client_ip_header"`   // default X-Real-IP; supports X-Forwarded-For
	TrustedProxyHops int      `yaml:"trusted_proxy_hops"` // X-Forwarded-For: hop from the right (1 = right-most)
	ProxyProtocol    bool     `yaml:"proxy_protocol"`     // strip a HAProxy PROXY v1/v2 header (AWS NLB, HAProxy)
	TrustedProxies   []string `yaml:"trusted_proxies"`    // CIDRs; forwarded headers are trusted only from these peers
}

// frontend is the process-wide resolved config, set once at serve startup.
var frontend FrontendConfig

func setFrontend(p Policy) {
	if p.Frontend != nil {
		frontend = *p.Frontend
	} else {
		frontend = FrontendConfig{}
	}
}

func remoteIP(r *http.Request) string {
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

// resolveClientIP derives the real client IP per the frontend config.
func resolveClientIP(r *http.Request, fe FrontendConfig) string {
	peer := remoteIP(r)
	// Edge and PROXY-protocol both make the socket peer the real client: at the
	// edge nothing in front rewrites it, and with PROXY protocol the listener has
	// already replaced the peer with the client the PROXY header named.
	if fe.Edge || fe.ProxyProtocol {
		return peer
	}
	// With a trusted-proxy allowlist, forwarded headers are honoured only when the
	// immediate peer is one of those proxies; a client connecting directly (not via
	// the LB) cannot spoof its own client IP.
	if len(fe.TrustedProxies) > 0 && !ipInCIDRs(peer, fe.TrustedProxies) {
		return peer
	}
	hdr := fe.ClientIPHeader
	if hdr == "" {
		hdr = "X-Real-IP"
	}
	v := r.Header.Get(hdr)
	if v == "" {
		return peer
	}
	if strings.EqualFold(hdr, "X-Forwarded-For") {
		parts := strings.Split(v, ",")
		hops := fe.TrustedProxyHops
		if hops < 1 {
			hops = 1
		}
		idx := len(parts) - hops
		if idx < 0 {
			idx = 0
		}
		return strings.TrimSpace(parts[idx])
	}
	return strings.TrimSpace(v)
}

func clientIP(r *http.Request) string { return resolveClientIP(r, frontend) }

// ipInCIDRs reports whether ip (a bare address) falls in any of the CIDRs.
func ipInCIDRs(ip string, cidrs []string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil && n.Contains(p) {
			return true
		}
	}
	return false
}

// serveFront runs srv, wrapping its listener with PROXY-protocol parsing when the
// frontend declares it (AWS NLB / HAProxy PROXY mode). All three data-plane
// servers (guard/divert/honeypot) go through here so the real client IP is
// recovered the same way regardless of which one faces the network.
func serveFront(srv *http.Server) error {
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}
	if frontend.ProxyProtocol {
		ln = proxyListener{ln}
	}
	return srv.Serve(ln)
}

func mustProxy(target string) http.Handler {
	u, err := url.Parse(target)
	if err != nil {
		fatal(err)
	}
	return httputil.NewSingleHostReverseProxy(u)
}

func serveDivert(p Policy, listen, honeyURL, realURL, quarantineFile string) {
	setFrontend(p)
	q := &quarantine{path: quarantineFile, set: map[string]bool{}}
	q.reload()
	var mu sync.Mutex
	enc := json.NewEncoder(os.Stdout)
	d := &diverter{q: q, real: mustProxy(realURL), honey: mustProxy(honeyURL), service: p.Service,
		seen: map[string]bool{}, report: func(i Incident) { mu.Lock(); enc.Encode(i); mu.Unlock() }}
	srv := &http.Server{Addr: listen, Handler: d, ReadHeaderTimeout: 10 * time.Second}
	fatal(serveFront(srv))
}
