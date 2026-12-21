package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestSaltIsZeroConfigPerService(t *testing.T) {
	// with no explicit seed, two services on the same host still differ
	a := saltOf(Policy{Service: "shop"})
	b := saltOf(Policy{Service: "blog"})
	if a == b {
		t.Fatal("salt did not vary by service")
	}
	// an explicit seed is honoured and stable
	if saltOf(Policy{Seed: "x", Service: "shop"}) != saltOf(Policy{Seed: "x", Service: "blog"}) {
		t.Fatal("explicit seed should override service")
	}
}

func TestHoneytokensDifferPerInstall(t *testing.T) {
	x, y := newSecrets(saltOf(Policy{Seed: "alpha"})), newSecrets(saltOf(Policy{Seed: "beta"}))
	if x.env() == y.env() || x.awsKeyID == y.awsKeyID || x.stripe == y.stripe {
		t.Fatal("honeytokens identical across installs - a cross-install signature")
	}
	// they still look like a real secrets file
	for _, want := range []string{"AWS_ACCESS_KEY_ID=AKIA", "AWS_SECRET_ACCESS_KEY=", "DB_PASSWORD="} {
		if !strings.Contains(x.env(), want) {
			t.Fatalf("env missing %q: %q", want, x.env())
		}
	}
}

func TestSeededVocabVariesAndFoldsSite(t *testing.T) {
	site := []string{"/orders", "/invoices/pdf"}
	v := seededVocab(saltOf(Policy{Seed: "alpha"}), site)
	joined := " " + strings.Join(v, " ") + " "
	for _, w := range []string{"orders", "invoices", "pdf"} {
		if !strings.Contains(joined, " "+w+" ") {
			t.Fatalf("site word %q not folded into maze vocab: %v", w, v)
		}
	}
	// different salts order the vocab differently (so the maze is not identical)
	if strings.Join(seededVocab(123, nil), ",") == strings.Join(seededVocab(456, nil), ",") {
		t.Fatal("vocab order identical across installs")
	}
}

func mkTarpit(seed string) *tarpit {
	return newTarpit(Policy{Service: "s", Binary: "/b", Mode: "monitor", Seed: seed, Tarpit: &TarpitConfig{Enabled: true}}, nil)
}

func TestTarpitContentUniquePerInstallStableWithin(t *testing.T) {
	a := mkTarpit("alpha")
	_, p1 := a.buildPage("/x", "id=1")
	_, p1again := a.buildPage("/x", "id=1")
	if !bytes.Equal(p1, p1again) {
		t.Fatal("same install must serve a URL consistently")
	}
	_, p2 := mkTarpit("beta").buildPage("/x", "id=1")
	if bytes.Equal(p1, p2) {
		t.Fatal("two installs produced byte-identical maze pages (fingerprintable)")
	}
}
