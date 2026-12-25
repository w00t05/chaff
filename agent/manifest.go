package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// manifestName is the on-disk record an install leaves in its (salted) install
// dir so later operator commands — status, uninstall — know exactly what was
// laid down without the operator re-supplying the original install flags. It
// lives alongside policy.yaml inside the mode-0750 install dir; an on-host
// reader who can open it can already run `<bin> footprint` for the same facts,
// so it widens no attack surface. It is NOT required: status/uninstall fall
// back to re-deriving a best-effort plan from the policy when it is absent.
const manifestName = "install.json"

// manifestVersion is bumped when the on-disk shape changes incompatibly.
const manifestVersion = 1

// manifest is the resolved, as-installed plan: the unit set, the salted
// role->unit map, the loopback ports, the file paths, and the chosen topology.
// Everything a teardown or a health check needs.
type manifest struct {
	Version     int               `json:"version"`
	InstalledAt string            `json:"installed_at"`
	OS          string            `json:"os"`
	Mode        string            `json:"mode"`
	Minimal     bool              `json:"minimal"`
	Target      string            `json:"target,omitempty"`
	InstallDir  string            `json:"install_dir"`
	LogDir      string            `json:"log_dir"`
	BinPath     string            `json:"bin_path"`
	PolicyPath  string            `json:"policy_path"`
	Quarantine  string            `json:"quarantine"`
	EntryAddr   string            `json:"entry_addr"`
	EntryUnit   string            `json:"entry_unit"`
	FrontKind   string            `json:"front_kind"`
	FrontName   string            `json:"front_name,omitempty"`
	AppService  string            `json:"app_service,omitempty"`
	DropinPath  string            `json:"dropin_path,omitempty"`
	GuardPort   int               `json:"guard_port"`
	DivertPort  int               `json:"divert_port"`
	HoneyPort   int               `json:"honeypot_port"`
	UnitOrder   []string          `json:"unit_order"`
	RoleUnit    map[string]string `json:"role_unit"`
	ReflexNames []string          `json:"reflex_names,omitempty"` // Tetragon tracingpolicy names (for teardown)
	ReflexFiles []string          `json:"reflex_files,omitempty"` // the generated policy files on disk
	SysmonPath  string            `json:"sysmon_path,omitempty"`
	Logs        map[string]string `json:"logs"` // role -> its log file
}

// manifestFrom captures the resolved install plan. mode is the merged policy's
// final mode (after any --mode override).
func manifestFrom(pl installPlan, o installOpts, mode, polName string) manifest {
	mf := manifest{
		Version:     manifestVersion,
		InstalledAt: time.Now().UTC().Format(time.RFC3339),
		OS:          pl.os,
		Mode:        mode,
		Minimal:     o.minimal,
		Target:      o.target,
		InstallDir:  pl.installDir,
		LogDir:      pl.logDir,
		BinPath:     pl.binPath,
		PolicyPath:  pl.policyPath,
		Quarantine:  pl.quarantine,
		EntryAddr:   pl.entryAddr,
		EntryUnit:   pl.entryUnit,
		FrontKind:   pl.frontKind,
		FrontName:   pl.frontName,
		AppService:  o.appService,
		DropinPath:  pl.dropinPath,
		GuardPort:   pl.fp.GuardPort,
		DivertPort:  pl.fp.DivertPort,
		HoneyPort:   pl.fp.HoneyPort,
		UnitOrder:   pl.unitOrder,
		RoleUnit:    pl.roleUnit,
		Logs: map[string]string{
			"guard":  pl.guardLog,
			"divert": pl.divertLog,
			"tarpit": pl.tarpitLog,
			"brain":  pl.brainLog,
			"reflex": pl.reflexLog,
		},
	}
	if pl.os == "windows" {
		mf.SysmonPath = pl.sysmonPath
	} else {
		// Tetragon policy metadata names, as generate*/selfPolicy set them.
		mf.ReflexNames = []string{polName, polName + "-denied", polName + "-self"}
		mf.ReflexFiles = []string{pl.enfPath, pl.denPath, pl.selfPath}
	}
	return mf
}

// writeManifest persists the manifest into the install dir (0640).
func writeManifest(installDir string, mf manifest) error {
	b, err := json.MarshalIndent(mf, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(filepath.Join(installDir, manifestName), b, 0640)
}

// readManifest loads a manifest from a specific install dir. ok is false (no
// error) when the file simply isn't there, so callers can fall back cleanly.
func readManifest(installDir string) (mf manifest, ok bool, err error) {
	b, err := os.ReadFile(filepath.Join(installDir, manifestName))
	if os.IsNotExist(err) {
		return manifest{}, false, nil
	}
	if err != nil {
		return manifest{}, false, err
	}
	if err := json.Unmarshal(b, &mf); err != nil {
		return manifest{}, false, err
	}
	return mf, true, nil
}

// resolveManifest finds the install for a policy the operator named. It tries,
// in order: the dir the policy file sits in (handles --dir, where the operator
// passes <customdir>/policy.yaml), then the salt-derived footprint install dir.
// When neither has a manifest it synthesizes a best-effort one from the policy
// alone (default install opts), so status/uninstall still work on an install
// that predates the manifest — returning derived=true so the caller can warn.
func resolveManifest(policyPath string, p Policy) (mf manifest, derived bool) {
	candidates := []string{filepath.Dir(policyPath), footprintOf(p).InstallDir}
	seen := map[string]bool{}
	for _, dir := range candidates {
		if dir == "" || seen[dir] {
			continue
		}
		seen[dir] = true
		if m, ok, err := readManifest(dir); err == nil && ok {
			return m, false
		}
	}
	// Fall back: re-derive the full-chain plan with default opts.
	pl := buildInstallPlan(p, installOpts{target: "", front: "sidecar", frontName: ""})
	return manifestFrom(pl, installOpts{}, p.Mode, footprintOf(p).PolicyName), true
}
