package main

import (
	"math/rand"
	"os"
	"runtime"
)

// FootprintConfig lets an operator pin any part of CHAFF's on-host, attacker-
// observable identity. Every field is optional: whatever is left empty is
// derived from the per-install salt, so no two installs share a signature and
// an operator who sets nothing still gets a unique, unguessable footprint.
// Pin a field only when a stable name helps debugging or integration.
//
// A fixed product name ("chaff", "zd", ...) on disk or in `ps`/`tetra` output
// is itself a signature an attacker can grep for and a scripted kill can target.
// Deriving the footprint from the salt means discovering one install teaches
// the attacker nothing about the next, the same way the fake world already works.
type FootprintConfig struct {
	PolicyName  string `yaml:"policy_name"`          // Tetragon tracingpolicy base name
	BinaryName  string `yaml:"binary_name"`          // on-disk / argv0 name the installer uses
	InstallDir  string `yaml:"install_dir"`          // where the binary + policy live
	LogDir      string `yaml:"log_dir"`              // where the component logs are written
	GuardPort   int    `yaml:"guard_port"`           // loopback ports for the internal chain
	DivertPort  int    `yaml:"divert_port"`
	HoneyPort   int    `yaml:"honeypot_port"`
	BlockStatus int    `yaml:"block_status"`         // what the guard returns on a block
	BlockBody   string `yaml:"block_body"`           // set to mimic the protected app's own error
	BlockCT     string `yaml:"block_content_type"`
}

// Footprint is the resolved per-install identity. Deterministic for a given
// salt, so every subcommand (gen/watch/check/guard/...) agrees on the names.
type Footprint struct {
	PolicyName, BinaryName, InstallDir, LogDir, BlockCT string
	GuardPort, DivertPort, HoneyPort, BlockStatus       int
	BlockBody                                           []byte
}

// lword builds a lowercase RFC1123-safe token (valid as a Tetragon/k8s name and
// as a path segment), starting with a letter. Carries no product string.
func lword(r *rand.Rand, n int) string {
	const a = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	b[0] = a[r.Intn(26)]
	for i := 1; i < n; i++ {
		b[i] = a[r.Intn(len(a))]
	}
	return string(b)
}

// defaultDirs picks the install and log directory for the target OS, keeping the
// salted leaf. Overridable by the policy footprint block; on Windows it honours
// %ProgramFiles%/%ProgramData% when set (the installer runs on the target host).
func defaultDirs(goos, instLeaf, logLeaf string) (install, log string) {
	if goos == "windows" {
		pf := os.Getenv("ProgramFiles")
		if pf == "" {
			pf = `C:\Program Files`
		}
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return pf + `\` + instLeaf, pd + `\` + logLeaf + `\logs`
	}
	return "/usr/lib/" + instLeaf, "/var/log/" + logLeaf
}

// footprintOf resolves this install's footprint: salt-derived by default, with
// any field the policy pins taking precedence.
func footprintOf(p Policy) Footprint {
	r := rngOf(saltOf(p) ^ 0xf007c0ffee5a1701)
	base := 20000 + r.Intn(20000)
	// Draw the salted leaves in a fixed order so a given salt maps to the same
	// names regardless of OS; only the directory *prefix* is platform-specific.
	polName, binName := lword(r, 12), lword(r, 10)
	instLeaf, logLeaf := lword(r, 10), lword(r, 10)
	instDir, logDir := defaultDirs(runtime.GOOS, instLeaf, logLeaf)
	fp := Footprint{
		PolicyName:  polName,
		BinaryName:  binName,
		InstallDir:  instDir,
		LogDir:      logDir,
		GuardPort:   base,
		DivertPort:  base + 1,
		HoneyPort:   base + 2,
		BlockStatus: 404, // a block reads as "resource not found", not a security control
		BlockBody:   []byte("{\"error\":\"not found\"}\n"),
		BlockCT:     "application/json",
	}
	c := p.Footprint
	if c == nil {
		return fp
	}
	if c.PolicyName != "" {
		fp.PolicyName = c.PolicyName
	}
	if c.BinaryName != "" {
		fp.BinaryName = c.BinaryName
	}
	if c.InstallDir != "" {
		fp.InstallDir = c.InstallDir
	}
	if c.LogDir != "" {
		fp.LogDir = c.LogDir
	}
	if c.GuardPort != 0 {
		fp.GuardPort = c.GuardPort
	}
	if c.DivertPort != 0 {
		fp.DivertPort = c.DivertPort
	}
	if c.HoneyPort != 0 {
		fp.HoneyPort = c.HoneyPort
	}
	if c.BlockStatus != 0 {
		fp.BlockStatus = c.BlockStatus
	}
	if c.BlockBody != "" {
		fp.BlockBody = []byte(c.BlockBody)
	}
	if c.BlockCT != "" {
		fp.BlockCT = c.BlockCT
	}
	return fp
}
