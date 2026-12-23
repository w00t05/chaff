package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"testing"
	"time"
)

// Benchmarks CHAFF's inline data-guard overhead. Each size is run twice: once
// through a bare reverse proxy (passthrough baseline) and once through the full
// guard (canary + PII + secret scan, per-client metering). The two share the
// same backend, HTTP client and loopback transport, so the DELTA in ns/op is
// CHAFF's added cost and nothing else. Run:
//
//	go test -run=^$ -bench=BenchmarkGuardOverhead -benchmem
func benchBody(size int, kind string) []byte {
	var unit []byte
	switch kind {
	case "json": // realistic customer records: emails + numbers (the data-endpoint worst case)
		unit = []byte(`{"id":10482,"name":"Jordan Avery","email":"jordan.avery@example.com","phone":"5551234567","city":"Riverton","balance":128.50},`)
	default: // prose: no '@', no digits — the common web-page case
		unit = []byte("the quick brown fox jumps over the lazy dog. ")
	}
	return bytes.Repeat(unit, size/len(unit)+1)[:size]
}

func benchBackend(body []byte, ct string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ct)
		w.Write(body)
	}))
}

func benchGuardHandler(target string) http.Handler {
	u, _ := url.Parse(target)
	p := Policy{Service: "bench", Binary: "/usr/bin/node", Mode: "monitor",
		Data: DataPolicy{MaxPerResponse: 1000, MaxPerClient: 100000, WindowMinutes: 10, MaxSecretsPerResponse: 0}}
	salt := saltOf(p)
	p.Data.Canaries = genCanaries(salt)
	lc := make([][]byte, len(p.Data.Canaries))
	for i, c := range p.Data.Canaries {
		lc[i] = bytes.ToLower([]byte(c))
	}
	g := &Guard{p: p, fp: footprintOf(p), salt: salt, lcCanaries: lc,
		clients: map[string]*client{}, now: time.Now, report: func(Incident) {}}
	return g.handler(u)
}

func benchThrough(b *testing.B, h http.Handler, size int) {
	front := httptest.NewServer(h)
	defer front.Close()
	client := front.Client()
	b.SetBytes(int64(size))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := client.Get(front.URL + "/x")
		if err != nil {
			b.Fatal(err)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
	}
}

func BenchmarkGuardOverhead(b *testing.B) {
	cases := []struct {
		name string
		size int
		ct   string
		kind string
	}{
		{"customerjson-10KB", 10 << 10, "application/json", "json"},   // typical API page (~85 records)
		{"customerjson-100KB", 100 << 10, "application/json", "json"}, // large data page
		{"customerjson-1MB", 1 << 20, "application/json", "json"},     // bulk dump (abnormal; also trips bulk-leak)
		{"prose-100KB", 100 << 10, "text/html", "prose"},              // common web page: no PII markers
		{"image-1MB", 1 << 20, "image/jpeg", "prose"},                 // non-text: content-type skip path
	}
	for _, c := range cases {
		be := benchBackend(benchBody(c.size, c.kind), c.ct)
		guard := benchGuardHandler(be.URL)
		pass := httputil.NewSingleHostReverseProxy(mustURL(be.URL))
		b.Run(c.name+"/passthrough", func(b *testing.B) { benchThrough(b, pass, c.size) })
		b.Run(c.name+"/chaff", func(b *testing.B) { benchThrough(b, guard, c.size) })
		be.Close()
	}
}

func mustURL(s string) *url.URL { u, _ := url.Parse(s); return u }
