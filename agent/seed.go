package main

import (
	"fmt"
	"hash/fnv"
	"math/rand"
	"os"
	"strings"
)

// Per-install uniqueness. Everything an attacker can observe about the fake
// world - the honeytokens, the maze vocabulary, drip timing, how long before a
// leak triggers a lockdown - is derived from one per-deployment salt. So a
// signature captured from one CHAFF install (its tokens, its timing, its block
// behaviour) matches no other install: detecting the trap once buys the
// attacker nothing against the next target. That kills the economics of a
// CHAFF-fingerprint database, the way WAFs get fingerprinted today.

// saltOf resolves the per-install salt. An explicit policy seed wins; with none
// we still differ per host+service, so uniqueness is zero-config.
func saltOf(p Policy) uint64 {
	s := p.Seed
	if s == "" {
		host, _ := os.Hostname()
		s = host + "|" + p.Service
	}
	h := fnv.New64a()
	h.Write([]byte("chaff\x00" + s))
	return h.Sum64()
}

func rngOf(salt uint64) *rand.Rand { return rand.New(rand.NewSource(int64(salt))) }

func alnum(r *rand.Rand, n int) string {
	const a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = a[r.Intn(len(a))]
	}
	return string(b)
}

func upperNum(r *rand.Rand, n int) string {
	const a = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	b := make([]byte, n)
	for i := range b {
		b[i] = a[r.Intn(len(a))]
	}
	return string(b)
}

// secrets holds the honeytoken values a single install serves. They look like
// real leaked credentials but are per-install and inert.
type secrets struct {
	awsKeyID, awsSecret, dbPass, jwt, stripe, sendgrid, shadowHash string
}

func newSecrets(salt uint64) *secrets {
	r := rngOf(salt ^ 0x5a1700c0ffee)
	return &secrets{
		awsKeyID:   "AKIA" + upperNum(r, 16),
		awsSecret:  alnum(r, 40),
		dbPass:     alnum(r, 12),
		jwt:        alnum(r, 32),
		stripe:     "sk_live_" + alnum(r, 24),
		sendgrid:   "SG." + alnum(r, 22) + "." + alnum(r, 22),
		shadowHash: "$6$" + alnum(r, 8) + "$" + alnum(r, 43),
	}
}

func (s *secrets) env() string {
	return fmt.Sprintf("DB_HOST=10.0.0.14\nDB_USER=portal\nDB_PASSWORD=%s\nAWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\nJWT_SECRET=%s\n",
		s.dbPass, s.awsKeyID, s.awsSecret, s.jwt)
}

// sec is the active install's honeytokens. It defaults to a stable dev set and
// is replaced by installSecrets at serve time so each deployment differs.
var sec = newSecrets(0)

func installSecrets(salt uint64) { sec = newSecrets(salt) }

// genCanaries derives this install's canary honeytokens from the salt: values
// an operator plants in the real datastore (see `chaff canaries`) that no
// legitimate page ever returns. They look like ordinary customer records so an
// attacker scraping in bulk grabs them too; their appearance in a real
// response is then a high-confidence leak signal that arms lockdown. Per
// install, so a canary learned from one CHAFF deployment is useless elsewhere.
func genCanaries(salt uint64) []string {
	r := rngOf(salt ^ 0xca4a71e5ca4a71e5)
	first := []string{"james", "mary", "robert", "linda", "michael", "sarah", "david", "emma", "john", "susan", "peter", "karen"}
	last := []string{"smith", "jones", "williams", "brown", "taylor", "davies", "wilson", "evans", "clark", "hall", "walker", "young"}
	dom := []string{"gmail.com", "outlook.com", "yahoo.com", "icloud.com", "hotmail.com", "proton.me"}
	var out []string
	for i := 0; i < 3; i++ {
		out = append(out, fmt.Sprintf("%s.%s%d@%s",
			first[r.Intn(len(first))], last[r.Intn(len(last))], 1000+r.Intn(9000), dom[r.Intn(len(dom))]))
	}
	return append(out, luhnCard(r)) // a card too, so a dumped card column also trips
}

// luhnCard builds a 16-digit Visa-shaped number with a valid check digit, so it
// is indistinguishable from a real card and passes the guard's Luhn test.
func luhnCard(r *rand.Rand) string {
	d := []byte{'4'}
	for i := 0; i < 14; i++ {
		d = append(d, byte('0'+r.Intn(10)))
	}
	for c := byte('0'); c <= '9'; c++ {
		if luhn(string(append(append([]byte{}, d...), c))) {
			return string(append(d, c))
		}
	}
	return string(append(d, '0'))
}

// baseVocab seeds the maze. Kept generic; a real site's own path words are
// mixed in per install so the maze resembles the site it protects.
var baseVocab = []string{"admin", "export", "backup", "users", "config", "api", "v2", "internal",
	"report", "billing", "session", "token", "legacy", "debug", "download", "audit", "keys", "db", "archive", "staging"}

// seededVocab returns a per-install word list: the base list shuffled by the
// salt, with site-specific words (from learned routes) folded in.
func seededVocab(salt uint64, extra []string) []string {
	words := map[string]bool{}
	var out []string
	add := func(w string) {
		w = strings.Trim(strings.ToLower(w), "/ ")
		if w == "" || len(w) > 24 || words[w] {
			return
		}
		words[w] = true
		out = append(out, w)
	}
	for _, w := range extra {
		for _, seg := range strings.Split(w, "/") {
			add(seg)
		}
	}
	for _, w := range baseVocab {
		add(w)
	}
	r := rngOf(salt ^ 0x7a1b)
	r.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	if len(out) == 0 {
		out = append(out, "data")
	}
	return out
}

// jitterInt returns base scaled by a random factor in [1-frac, 1+frac].
func jitterInt(r *rand.Rand, base int, frac float64) int {
	if base <= 0 {
		return base
	}
	lo := 1 - frac
	v := int(float64(base) * (lo + r.Float64()*2*frac))
	if v < 1 {
		v = 1
	}
	return v
}
