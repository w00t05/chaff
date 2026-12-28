package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// status gives the operator the one thing install never did: a straight answer
// to "is it actually working?" It reads the install manifest and checks, live,
// that every service is up, every loopback port is listening, the reflex layer
// is loaded, and how many incidents have been recorded — then prints a single
// verdict line. No flags beyond the policy path.
//
//	chaff status POLICY
func status(args []string) {
	if len(args) < 1 {
		log.Fatal("usage: chaff status POLICY")
	}
	p, err := load(args[0])
	if err != nil {
		log.Fatalf("load policy: %v", err)
	}
	mf, derived := resolveManifest(args[0], p)
	if derived {
		fmt.Println("note: no install manifest found; showing a derived view (names/ports from the policy).")
		fmt.Println("      run on the host where `chaff install` wrote the install dir for a live check.")
		fmt.Println()
	}

	fmt.Printf("CHAFF status — %s\n", mf.InstallDir)
	fmt.Printf("  mode:       %s\n", orNA(mf.Mode))
	fmt.Printf("  topology:   %s%s\n", mf.FrontKind, frontNameSuffix(mf.FrontName))
	fmt.Printf("  entry:      %s%s\n", orNA(mf.EntryAddr), roleUnitSuffix(mf.EntryUnit))
	fmt.Println()

	ok := true // overall green until a required piece is down

	// 1. Services. On Linux, systemctl is-active each salted unit; on Windows,
	//    sc query. A manifest from another host (derived/cross-OS) can't be
	//    checked live — say so instead of reporting false failures.
	fmt.Println("  services:")
	if mf.OS != "" && mf.OS != hostOS() {
		fmt.Printf("    (target OS %s != this host %s — cannot check services live)\n", mf.OS, hostOS())
	} else {
		sensorOn := reflexAvailable(mf.OS)
		for _, role := range roleOrder(mf) {
			unit := mf.RoleUnit[role]
			if unit == "" {
				continue
			}
			state := serviceState(mf.OS, unit)
			up := state == "active" || state == "running"
			// The reflex watcher is designed to stay off until the kernel sensor
			// (Tetragon/Sysmon) is installed — install leaves it disabled. An
			// inactive watch with no sensor is the expected state, not a failure;
			// flag it as a warning and don't count it against the verdict. With a
			// sensor present, an inactive watch IS a real failure.
			if !up && reflexWatchExpectedOff(role, sensorOn) {
				fmt.Printf("    ! %-9s %-7s %s  (reflex sensor absent — expected off)\n", role, state, unit)
				continue
			}
			if !up {
				ok = false
			}
			fmt.Printf("    %s %-9s %-7s %s\n", markFor(up), role, state, unit)
		}
	}

	// 2. Loopback ports — the data plane actually bound and listening.
	fmt.Println("  listeners:")
	for _, pc := range portChecks(mf) {
		up := dialable(pc.addr)
		if !up {
			ok = false
		}
		fmt.Printf("    %s %-9s %s\n", markFor(up), pc.role, pc.addr)
	}

	// 3. Reflex layer (kernel enforcement). Absent is a warning, not a failure:
	//    the data plane runs without it.
	fmt.Println("  reflex:")
	printReflexStatus(mf)

	// 4. Incidents recorded so far — proof the pipeline is seeing traffic.
	fmt.Println("  incidents:")
	for _, role := range []string{"guard", "divert", "brain", "reflex"} {
		lg := mf.Logs[role]
		if lg == "" {
			continue
		}
		n, last := logStats(lg)
		if n == 0 {
			fmt.Printf("    %-7s 0\n", role)
		} else {
			fmt.Printf("    %-7s %d%s\n", role, n, lastSuffix(last))
		}
	}

	// 5. Canaries — can't verify they're planted in the datastore from here, so
	//    nudge, with the exact command.
	fmt.Printf("\n  canaries:   %d generated — plant them with `%s canaries %s` if you haven't.\n",
		len(genCanaries(saltOf(p))), shortBin(mf.BinPath), mf.PolicyPath)

	fmt.Println()
	if derived {
		fmt.Println("verdict: derived view only — no live health was checked.")
		return
	}
	if ok {
		fmt.Println("verdict: ✓ CHAFF is live and inline.")
	} else {
		fmt.Println("verdict: ✗ degraded — one or more required components are down (see ✗ above).")
		os.Exit(1)
	}
}

// activationSummary is the compact liveness check install runs right after
// --activate: it confirms the pieces activation controls (services up, our
// loopback listeners bound) are actually live, without the full status report
// and without ever exiting. The front snippet and canaries are still the
// operator's to do, so it names them rather than claiming the chain is inline.
func activationSummary(mf manifest) {
	if mf.OS != "" && mf.OS != runtime.GOOS {
		return
	}
	svcUp, svcTotal := 0, 0
	for _, role := range roleOrder(mf) {
		unit := mf.RoleUnit[role]
		if unit == "" {
			continue
		}
		svcTotal++
		if st := serviceState(mf.OS, unit); st == "active" || st == "running" {
			svcUp++
		}
	}
	// Give the listeners a moment to bind after enable --now.
	lisUp, lisTotal := 0, 0
	for _, pc := range portChecks(mf) {
		lisTotal++
		ok := false
		for i := 0; i < 10 && !ok; i++ {
			if ok = dialable(pc.addr); !ok {
				time.Sleep(150 * time.Millisecond)
			}
		}
		if ok {
			lisUp++
		}
	}
	fmt.Printf("  self-check: services %s (%d/%d), listeners %s (%d/%d)\n",
		markFor(svcUp == svcTotal && svcTotal > 0), svcUp, svcTotal,
		markFor(lisUp == lisTotal && lisTotal > 0), lisUp, lisTotal)
	if svcUp == svcTotal && lisUp == lisTotal && svcTotal > 0 {
		fmt.Println("  CHAFF is running. It goes inline once you point the front at it (step 2) — then `chaff status` reads ✓.")
	} else {
		fmt.Println("  some components are not up yet — run `chaff status` on this policy for the per-component detail.")
	}
}

// reflexWatchExpectedOff reports whether a down unit is the reflex watcher in
// its expected-off state: the watch/watchwin role with no kernel sensor present.
// Install leaves that unit disabled until Tetragon/Sysmon is installed, so it
// must not count against the health verdict. Any other down unit — or the watch
// unit when a sensor IS present — is a real failure.
func reflexWatchExpectedOff(role string, sensorOn bool) bool {
	return (role == "watch" || role == "watchwin") && !sensorOn
}

// --- small status helpers ---

type portCheck struct {
	role, addr string
}

// portChecks returns the loopback endpoints that must be listening for this
// topology: the entry point plus the internal chain ports.
func portChecks(mf manifest) []portCheck {
	var cs []portCheck
	cs = append(cs, portCheck{"entry", loopbackOf(mf.EntryAddr)})
	if !mf.Minimal {
		cs = append(cs,
			portCheck{"guard", fmt.Sprintf("127.0.0.1:%d", mf.GuardPort)},
			portCheck{"honeypot", fmt.Sprintf("127.0.0.1:%d", mf.HoneyPort)},
		)
	}
	return cs
}

// loopbackOf makes an address dialable from this host: a 0.0.0.0 bind is probed
// on 127.0.0.1.
func loopbackOf(addr string) string {
	if addr == "" {
		return ""
	}
	if h, port, err := net.SplitHostPort(addr); err == nil && (h == "0.0.0.0" || h == "" || h == "::") {
		return "127.0.0.1:" + port
	}
	return addr
}

// dialable reports whether something is listening at addr (short timeout).
func dialable(addr string) bool {
	if addr == "" {
		return false
	}
	c, err := net.DialTimeout("tcp", addr, 400*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// serviceState returns active/running/inactive/missing for a unit/service.
func serviceState(goos, unit string) string {
	if goos == "windows" {
		out, _ := exec.Command("sc", "query", unit).CombinedOutput()
		s := string(out)
		switch {
		case strings.Contains(s, "RUNNING"):
			return "running"
		case strings.Contains(s, "STOPPED"):
			return "stopped"
		case strings.Contains(s, "does not exist"), strings.Contains(s, "1060"):
			return "missing"
		default:
			return "unknown"
		}
	}
	out, _ := exec.Command("systemctl", "is-active", unit).Output()
	st := strings.TrimSpace(string(out))
	if st == "" {
		return "missing"
	}
	return st // active | inactive | failed | activating | ...
}

// printReflexStatus reports whether the kernel reflex engine is present and,
// on Linux, whether this install's tracingpolicies are loaded.
func printReflexStatus(mf manifest) {
	sensor := sensorName(mf.OS)
	if mf.OS != "" && mf.OS != hostOS() {
		fmt.Printf("    (target OS %s — check %s on that host)\n", mf.OS, sensor)
		return
	}
	if mf.OS == "windows" {
		fmt.Printf("    %s %s %s\n", markFor(reflexAvailable("windows")), sensor,
			map[bool]string{true: "present", false: "NOT installed (reflexes off)"}[reflexAvailable("windows")])
		return
	}
	if !tetraAvailable() {
		fmt.Printf("    ! %s NOT installed — data plane runs, kernel reflexes OFF.\n", sensor)
		return
	}
	out, _ := exec.Command("tetra", "tracingpolicy", "list").CombinedOutput()
	list := string(out)
	for _, name := range mf.ReflexNames {
		loaded := strings.Contains(list, name)
		fmt.Printf("    %s %s %s\n", markFor(loaded), name,
			map[bool]string{true: "loaded", false: "not loaded"}[loaded])
	}
}

// logStats counts recorded lines and returns the last one (trimmed).
func logStats(path string) (n int, last string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, ""
	}
	for _, ln := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		n++
		last = ln
	}
	return n, last
}

func roleOrder(mf manifest) []string {
	if len(mf.UnitOrder) > 0 {
		// Map unit -> role so we print in install order with role labels.
		rev := map[string]string{}
		for role, unit := range mf.RoleUnit {
			rev[unit] = role
		}
		var roles []string
		for _, unit := range mf.UnitOrder {
			if r := rev[unit]; r != "" {
				roles = append(roles, r)
			}
		}
		if len(roles) > 0 {
			return roles
		}
	}
	return []string{"guard", "honeypot", "divert", "defend", "watch", "watchwin"}
}

func markFor(ok bool) string {
	if ok {
		return "✓"
	}
	return "✗"
}

func hostOS() string {
	return runtime.GOOS
}

func orNA(s string) string {
	if s == "" {
		return "(n/a)"
	}
	return s
}

func frontNameSuffix(name string) string {
	if name == "" {
		return ""
	}
	return " (" + name + ")"
}

func roleUnitSuffix(unit string) string {
	if unit == "" {
		return ""
	}
	return "  via " + unit
}

func lastSuffix(last string) string {
	if last == "" {
		return ""
	}
	if len(last) > 100 {
		last = last[:100] + "…"
	}
	return "  last: " + last
}

// shortBin falls back to the bare command when the path is unknown.
func shortBin(p string) string {
	if p == "" {
		return "chaff"
	}
	return p
}
