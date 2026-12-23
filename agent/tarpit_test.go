package main

import (
	"math/rand"
	"net/http/httptest"
	"strings"
	"testing"
)

func randSrc() *rand.Rand { return rand.New(rand.NewSource(1)) }

func newTestTarpit(cfg TarpitConfig) *tarpit {
	cfg.defaults()
	return &tarpit{cfg: cfg, service: "t", sem: make(chan struct{}, cfg.MaxConnsTotal), perCli: map[string]int{}}
}

func TestTarpitCapsProtectUs(t *testing.T) {
	tp := newTestTarpit(TarpitConfig{MaxConnsTotal: 4, MaxConnsPerClient: 2})
	if !tp.acquire("a") || !tp.acquire("a") {
		t.Fatal("first two for a should succeed")
	}
	if tp.acquire("a") {
		t.Fatal("per-client cap not enforced")
	}
	if !tp.acquire("b") || !tp.acquire("b") {
		t.Fatal("b should get two")
	}
	if tp.acquire("c") {
		t.Fatal("global cap not enforced")
	}
	tp.release("a")
	if !tp.acquire("c") {
		t.Fatal("release did not free a global slot")
	}
}

func TestBuildPageMazeAndSize(t *testing.T) {
	tp := newTestTarpit(TarpitConfig{MinBytes: 20000, MaxBytes: 40000, LinksPerPage: 10})
	ct, body := tp.buildPage("/nope/here", "x=1")
	if !strings.HasPrefix(ct, "text/html") || !strings.Contains(string(body), "<a href=") {
		t.Fatal("unknown path should be an html maze with links")
	}
	if len(body) < tp.cfg.MinBytes {
		t.Fatalf("maze too small: %d", len(body))
	}
	// Deterministic per URL (consistent-looking site).
	_, b2 := tp.buildPage("/nope/here", "x=1")
	if string(body) != string(b2) {
		t.Fatal("same URL should yield same page")
	}
	ctj, bj := tp.buildPage("/account", "id=5")
	if !strings.HasPrefix(ctj, "application/json") || !strings.Contains(string(bj), "@") || !strings.Contains(string(bj), "_related") {
		t.Fatal("known endpoint should be believable json wrapped with maze")
	}
	if strings.Contains(string(bj), ".test") || strings.Contains(string(bj), "example-corp") {
		t.Fatalf("tarpit json still carries a placeholder tell: %s", bj)
	}
	if len(bj) < tp.cfg.MinBytes {
		t.Fatalf("json page not padded: %d", len(bj))
	}
}

func TestFillerHasNoFormatTells(t *testing.T) {
	tp := newTestTarpit(TarpitConfig{})
	s := tp.filler(randSrc(), 20000)
	if strings.Contains(s, "%!") || strings.Contains(s, "(EXTRA") {
		t.Fatal("filler leaked a Go format error (a tarpit fingerprint)")
	}
}

func TestDripCountsAndStopsOnCancel(t *testing.T) {
	tp := newTestTarpit(TarpitConfig{DripBytesPerSec: 100000})
	body := strings.Repeat("A", 500)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	tp.drip(rec, done, "text/plain", []byte(body))
	if int(tp.bytes) != len(body) || rec.Body.Len() != len(body) {
		t.Fatalf("drip byte count wrong: counter=%d written=%d", tp.bytes, rec.Body.Len())
	}

	tp2 := newTestTarpit(TarpitConfig{DripBytesPerSec: 20}) // chunk=2
	closed := make(chan struct{})
	close(closed)
	rec2 := httptest.NewRecorder()
	tp2.drip(rec2, closed, "text/plain", []byte(strings.Repeat("B", 200)))
	if tp2.bytes >= 200 {
		t.Fatalf("drip did not stop when client left: %d", tp2.bytes)
	}
}
