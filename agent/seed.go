package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"io"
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
	return append(out, honeyCard(salt, r)) // a card too, so a dumped card column also trips
}

// honeyBINs are realistic 16-digit issuer prefixes (Visa 4, Mastercard 51-55,
// Discover 6011/65), so a fake card reads like a real one instead of an obvious
// sequential test number.
var honeyBINs = []string{
	"4147", "4532", "4916", "4485", "4024", "4556",
	"5425", "5500", "5100", "5200", "5300", "5412",
	"6011", "6500",
}

// honeyCard builds a 16-digit number from a realistic issuer prefix that is
// indistinguishable from a real card (realistic BIN, valid Luhn) yet carries a
// hidden per-install signature so CHAFF can recognise its own served/planted
// data later, with no lookup table. Layout: digits 1-10 are BIN + random body;
// digits 11-15 are a salt-keyed MAC of digits 1-10; digit 16 is the Luhn check
// over digits 1-15. isHoneyCard reverses it. Without the install salt the MAC
// is unforgeable and the number looks ordinary; a random real card collides
// with the MAC only ~1 in 100000.
func honeyCard(salt uint64, r *rand.Rand) string {
	d := []byte(honeyBINs[r.Intn(len(honeyBINs))])
	for len(d) < 10 {
		d = append(d, byte('0'+r.Intn(10)))
	}
	d = append(d, []byte(cardMAC(salt, d[:10]))...) // digits 11-15
	for c := byte('0'); c <= '9'; c++ {
		if luhn(string(append(append([]byte{}, d...), c))) {
			return string(append(d, c))
		}
	}
	return string(append(d, '0'))
}

// cardMAC returns the 5-decimal-digit salt-keyed MAC of the first-10 digits.
func cardMAC(salt uint64, head []byte) string {
	var key [8]byte
	binary.BigEndian.PutUint64(key[:], salt)
	mac := hmac.New(sha256.New, key[:])
	mac.Write(head)
	sum := mac.Sum(nil)
	return fmt.Sprintf("%05d", binary.BigEndian.Uint32(sum[:4])%100000)
}

// isHoneyCard reports whether s is one of this install's honeytoken cards:
// a 16-digit, Luhn-valid number whose embedded MAC verifies under salt. Tolerant
// of spaces/dashes an attacker's dump may add.
func isHoneyCard(salt uint64, s string) bool {
	var d []byte
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			d = append(d, s[i])
		} else if s[i] != ' ' && s[i] != '-' {
			return false // a non-separator, non-digit rune: not a bare card
		}
	}
	if len(d) != 16 || !luhn(string(d)) {
		return false
	}
	return cardMAC(salt, d[:10]) == string(d[10:15])
}

// verifyDump scans a breach dump or paste (FILE, or stdin when path is "") for
// this install's honeytokens: served/planted cards recognised by their
// salt-keyed MAC, plus the planted canaries. A hit is proof the data came from
// this deployment. Read-only; the data never leaves the box.
func verifyDump(p Policy, path string) {
	var (
		data []byte
		err  error
	)
	if path == "" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		fatal(err)
	}
	salt := saltOf(p)
	hits, seen := 0, map[string]bool{}
	for _, c := range cardRE.FindAll(data, -1) {
		s := string(c)
		if !seen[s] && isHoneyCard(salt, s) {
			seen[s], hits = true, hits+1
			fmt.Printf("honeytoken card: %s\n", s)
		}
	}
	low := bytes.ToLower(data)
	for _, c := range append(genCanaries(salt), p.Data.Canaries...) {
		if c == "" || seen[c] {
			continue
		}
		if bytes.Contains(low, bytes.ToLower([]byte(c))) {
			seen[c], hits = true, hits+1
			fmt.Printf("canary: %s\n", c)
		}
	}
	if hits == 0 {
		fmt.Println("no CHAFF honeytokens from this install found in input")
	} else {
		fmt.Printf("%d CHAFF honeytoken(s) from this install present - proof the data originated here\n", hits)
	}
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
