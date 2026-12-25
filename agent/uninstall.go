package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// uninstall is the clean way back out — the thing that makes a sysadmin willing
// to try CHAFF in the first place. It reads the install manifest and reverses
// exactly what `install` laid down: stops and disables the services, removes the
// unit/service files, unloads the reflex policies, and deletes the install dir.
// Logs are kept unless --purge. It prints the plan and does nothing destructive
// unless --yes is given, mirroring install's review-first stance.
//
//	chaff uninstall POLICY [--purge] [--yes]
func uninstall(args []string) {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	var purge, yes bool
	fs.BoolVar(&purge, "purge", false, "also remove the log dir (incident history)")
	fs.BoolVar(&yes, "yes", false, "actually perform the teardown (without this, only the plan is printed)")
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		log.Fatal("usage: chaff uninstall POLICY [--purge] [--yes]")
	}
	policyPath := args[0]
	if err := fs.Parse(args[1:]); err != nil {
		log.Fatal(err)
	}
	p, err := load(policyPath)
	if err != nil {
		log.Fatalf("load policy: %v", err)
	}
	mf, derived := resolveManifest(policyPath, p)
	if derived {
		fmt.Println("note: no install manifest found; the plan below is derived from the policy.")
		fmt.Println("      names/ports are re-derived and should match, but verify before --yes.")
		fmt.Println()
	}
	if mf.OS != "" && mf.OS != runtime.GOOS {
		fmt.Printf("note: this install targets %s; run uninstall on that host. Showing the plan only.\n\n", mf.OS)
		yes = false
	}

	// Build the ordered list of actions. Services stop in reverse of start order.
	units := append([]string(nil), mf.UnitOrder...)
	for i, j := 0, len(units)-1; i < j; i, j = i+1, j-1 {
		units[i], units[j] = units[j], units[i]
	}

	fmt.Printf("CHAFF uninstall plan — %s\n\n", mf.InstallDir)
	fmt.Println("  services (stop + disable + remove unit files):")
	for _, u := range units {
		fmt.Printf("    - %s\n", u)
	}
	if mf.OS != "windows" && len(mf.ReflexNames) > 0 {
		fmt.Println("  reflex policies (tetra tracingpolicy delete):")
		for _, n := range mf.ReflexNames {
			fmt.Printf("    - %s\n", n)
		}
	}
	if mf.DropinPath != "" && mf.AppService != "" {
		fmt.Printf("  app sandbox drop-in:\n    - /etc/systemd/system/%s.service.d/%s\n", mf.AppService, filepath.Base(mf.DropinPath))
	}
	fmt.Printf("  files:\n    - remove install dir %s\n", mf.InstallDir)
	if purge {
		fmt.Printf("    - remove log dir     %s  (--purge)\n", mf.LogDir)
	} else {
		fmt.Printf("    - KEEP log dir       %s  (pass --purge to remove)\n", mf.LogDir)
	}

	if !yes {
		fmt.Println("\nnothing done. Re-run with --yes to perform this teardown.")
		fmt.Printf("then remove the CHAFF block from your %s front and reload it.\n", orFront(mf.FrontName))
		return
	}

	fmt.Println("\nperforming teardown...")
	run := func(name string, arg ...string) {
		cmd := exec.Command(name, arg...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Printf("  warn: %s %s: %v\n", name, strings.Join(arg, " "), err)
		}
	}

	if mf.OS == "windows" {
		for _, svc := range units {
			run("sc", "stop", svc)
			run("sc", "delete", svc)
		}
	} else {
		for _, u := range units {
			run("systemctl", "disable", "--now", u)
			_ = os.Remove(filepath.Join("/etc/systemd/system", u))
		}
		if mf.DropinPath != "" && mf.AppService != "" {
			_ = os.Remove(filepath.Join("/etc/systemd/system", mf.AppService+".service.d", filepath.Base(mf.DropinPath)))
			_ = os.Remove(filepath.Join("/etc/systemd/system", mf.AppService+".service.d"))
		}
		run("systemctl", "daemon-reload")
		if tetraAvailable() {
			for _, n := range mf.ReflexNames {
				run("tetra", "tracingpolicy", "delete", n)
			}
		}
	}

	if err := os.RemoveAll(mf.InstallDir); err != nil {
		fmt.Printf("  warn: remove install dir: %v\n", err)
	}
	if purge {
		if err := os.RemoveAll(mf.LogDir); err != nil {
			fmt.Printf("  warn: remove log dir: %v\n", err)
		}
	}

	fmt.Println("done — CHAFF removed.")
	fmt.Printf("final step: remove the CHAFF block from your %s front and reload it so traffic goes straight to the app again.\n", orFront(mf.FrontName))
}

func orFront(name string) string {
	if name == "" {
		return "web"
	}
	return name
}
