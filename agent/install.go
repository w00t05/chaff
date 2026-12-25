package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// install is the one-shot deployer. It learns the webroot, resolves this
// install's salted footprint, lays the binary + policy + honeypot profile into
// the footprint's install dir, generates the Tetragon policies and the systemd
// units for whichever chain was asked for, and prints the remaining operator
// steps (plant canaries, point the front, flip monitor->enforce). With
// --activate it also loads the Tetragon policies and enables the units; without
// it, nothing on the host is started, so a review can happen first.
//
// Everything attacker-observable (binary name, dirs, ports, policy name) comes
// from the footprint, so two installs never share a signature.
type installOpts struct {
	webroot, target, front, mode, appService, dir, listen, accessLog, binary string
	logDir                                                                   string // override the component log dir (default: salt-derived under /var/log)
	trustedProxies                                                           string // comma-separated CIDRs for lb mode
	osOverride                                                               string // cross-generate for another OS (default: this host)
	frontName                                                                string // resolved front for the printed snippet
	minimal, activate, dryRun                                                bool
}

type installPlan struct {
	fp         Footprint
	installDir string
	logDir     string
	binName    string
	binPath    string
	policyPath string
	profPath   string
	quarantine string
	enfPath    string
	denPath    string
	selfPath   string
	enfYAML    []byte
	denYAML    []byte
	selfYAML   []byte
	dropin     string // app-service sandbox drop-in text ("" if no --app-service)
	dropinPath string
	units      map[string]string // service file name -> unit text (Linux)
	unitOrder  []string          // deterministic order for printing/enabling
	roleUnit   map[string]string // canonical role -> unit/service name (operator key)
	entryUnit  string            // the front-facing unit (for messaging)
	os         string            // target OS: linux | windows
	winScript  string            // Windows: install-services.ps1 contents
	sysmonCfg  string            // Windows: Sysmon sensor config (reflex analog)
	sysmonPath string            // Windows: where the Sysmon config is written
	entryAddr  string            // where the front should send traffic / where we bind at the edge
	reflexLog  string
	guardLog   string
	divertLog  string
	tarpitLog  string
	brainLog   string
	frontKind  string
	frontName  string
}

const tetragonLog = "/var/log/tetragon/tetragon.log"

// tetraAvailable reports whether the Tetragon CLI is on PATH. Kernel reflexes
// (exec/write/outbound-connection kills) need Tetragon; the data plane does not.
// When it is absent the install still proceeds — the reflex layer is simply off
// until Tetragon is installed, at which point the already-generated policies can
// be loaded and the running watch service picks them up with no re-install.
func tetraAvailable() bool {
	_, err := exec.LookPath("tetra")
	return err == nil
}

// reflexAvailable reports whether the OS's reflex sensor engine is present:
// Tetragon (the tetra CLI) on Linux, Sysmon on Windows. Absent = the data plane
// still deploys, reflexes off until it is installed.
func reflexAvailable(goos string) bool {
	if goos == "windows" {
		for _, b := range []string{"sysmon", "sysmon64", "Sysmon64.exe"} {
			if _, err := exec.LookPath(b); err == nil {
				return true
			}
		}
		return false
	}
	return tetraAvailable()
}

// detectIIS reports whether IIS is present on this Windows host.
func detectIIS() bool {
	if _, err := exec.LookPath("appcmd"); err == nil {
		return true
	}
	win := os.Getenv("WINDIR")
	if win == "" {
		win = `C:\Windows`
	}
	for _, p := range []string{filepath.Join(win, `system32\inetsrv\appcmd.exe`), filepath.Join(win, `system32\inetsrv\w3wp.exe`)} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// frontProfile is how CHAFF should sit behind a given front: the topology kind
// and which real-client-IP header to trust.
type frontProfile struct {
	name    string // nginx | apache | caddy | haproxy | traefik | nlb | "" (edge, no front)
	kind    string // sidecar | lb | edge | nlb
	header  string // client_ip_header to trust ("" => X-Real-IP in sidecar)
	hops    int
	proxy   bool     // expect a PROXY protocol header (NLB / HAProxy PROXY mode)
	trusted []string // CIDRs: trust forwarded headers only from these peers
}

// profileFor maps a detected front to its deployment profile. nginx is the
// classic sidecar (operator sets X-Real-IP). The reverse proxies that add
// X-Forwarded-For themselves (Apache mod_proxy, Caddy, HAProxy, Traefik) are
// treated as an LB so CHAFF reads that header with no extra front config.
func profileFor(front string) frontProfile {
	switch front {
	case "nginx":
		return frontProfile{name: "nginx", kind: "sidecar"}
	case "apache", "caddy", "haproxy", "traefik":
		return frontProfile{name: front, kind: "lb", header: "X-Forwarded-For", hops: 1}
	case "iis":
		// IIS with ARR reverse-proxies and injects X-Forwarded-For (ARR's
		// "preserve client IP" option), so CHAFF reads it like any LB.
		return frontProfile{name: "iis", kind: "lb", header: "X-Forwarded-For", hops: 1}
	default:
		return frontProfile{kind: "edge"}
	}
}

// detectFrontName finds the most common front in use: first by a running
// process, then by a binary on PATH. "" means none found (CHAFF is the edge).
func detectFrontName() string {
	if runtime.GOOS == "windows" {
		if detectIIS() {
			return "iis"
		}
		return ""
	}
	byComm := map[string]string{
		"nginx": "nginx", "apache2": "apache", "httpd": "apache",
		"caddy": "caddy", "haproxy": "haproxy", "traefik": "traefik",
	}
	for _, c := range procComms() {
		if f, ok := byComm[c]; ok {
			return f
		}
	}
	for _, b := range []string{"nginx", "apache2", "httpd", "caddy", "haproxy", "traefik"} {
		if _, err := exec.LookPath(b); err == nil {
			return byComm[b]
		}
	}
	return ""
}

func procComms() []string {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		if b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm")); err == nil {
			out = append(out, strings.TrimSpace(string(b)))
		}
	}
	return out
}

// apacheBinary resolves the Apache server binary on this host for the reflex
// binary-match (Debian apache2 vs RHEL httpd).
func apacheBinary() string {
	for _, b := range []string{"apache2", "httpd"} {
		if p, err := exec.LookPath(b); err == nil {
			return p
		}
	}
	for _, p := range []string{"/usr/sbin/apache2", "/usr/sbin/httpd"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "/usr/sbin/apache2"
}

// applyTopology sets the policy's frontend block from the resolved profile and
// reports the real-IP note for the printed front snippet.
func applyTopology(p *Policy, prof frontProfile) (note string) {
	switch prof.kind {
	case "edge":
		p.Frontend = &FrontendConfig{Edge: true}
		return "edge: no front; CHAFF uses the socket peer and ignores forwarded headers"
	case "nlb":
		p.Frontend = &FrontendConfig{ProxyProtocol: true}
		return "nlb: reads the PROXY protocol header for the client IP (enable proxy protocol v2 on the target group)"
	case "lb":
		h := prof.header
		if h == "" {
			h = "X-Forwarded-For"
		}
		hops := prof.hops
		if hops < 1 {
			hops = 1
		}
		p.Frontend = &FrontendConfig{ClientIPHeader: h, TrustedProxyHops: hops, TrustedProxies: prof.trusted}
		note := "lb: trusts " + h + " (hop " + strconv.Itoa(hops) + " from the right)"
		if len(prof.trusted) > 0 {
			note += ", only from " + strings.Join(prof.trusted, ",")
		}
		return note
	default: // sidecar
		p.Frontend = nil
		return "sidecar: the front must set X-Real-IP (e.g. nginx: proxy_set_header X-Real-IP $remote_addr)"
	}
}

// buildInstallPlan resolves every path, port and unit file for the install. It
// performs NO I/O so it can be unit-tested; install() does the writing.
const winSysmonChannel = "Microsoft-Windows-Sysmon/Operational"

func buildInstallPlan(p Policy, o installOpts) installPlan {
	fp := footprintOf(p)
	targetOS := o.osOverride
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	pl := installPlan{fp: fp, frontKind: o.front, frontName: o.frontName, units: map[string]string{}, os: targetOS}

	pl.installDir = fp.InstallDir
	if o.dir != "" {
		pl.installDir = o.dir
	}
	pl.logDir = fp.LogDir
	if o.logDir != "" {
		pl.logDir = o.logDir
	}
	pl.binName = fp.BinaryName // bare: used for service/unit names
	binFile := fp.BinaryName
	if targetOS == "windows" {
		binFile += ".exe" // Windows needs the extension to execute the service binary
	}
	pl.binPath = filepath.Join(pl.installDir, binFile)
	pl.policyPath = filepath.Join(pl.installDir, "policy.yaml")
	pl.profPath = filepath.Join(pl.installDir, "honeypot-profile.json")
	pl.quarantine = filepath.Join(pl.installDir, "quarantine")
	pl.enfPath = filepath.Join(pl.installDir, fp.PolicyName+"-enf.yaml")
	pl.denPath = filepath.Join(pl.installDir, fp.PolicyName+"-den.yaml")
	pl.selfPath = filepath.Join(pl.installDir, fp.PolicyName+"-self.yaml")
	pl.enfYAML, _ = yaml.Marshal(generate(p))
	pl.denYAML, _ = yaml.Marshal(generateDenied(p))
	// Self-tamper watch keyed to the ACTUAL install/log dirs (honours --dir).
	pl.selfYAML, _ = yaml.Marshal(selfPolicy(fp.PolicyName, pl.binPath, pl.installDir, pl.logDir))
	if pl.os == "windows" { // Sysmon sensor config is the Windows reflex analog
		pl.sysmonCfg = sysmonConfig(p)
		pl.sysmonPath = filepath.Join(pl.installDir, "sysmon-config.xml")
	}
	pl.reflexLog = filepath.Join(pl.logDir, "reflex.jsonl")
	pl.guardLog = filepath.Join(pl.logDir, "guard.jsonl")
	pl.divertLog = filepath.Join(pl.logDir, "divert.jsonl")
	pl.tarpitLog = filepath.Join(pl.logDir, "tarpit.jsonl")
	pl.brainLog = filepath.Join(pl.logDir, "brain.jsonl")
	if o.appService != "" {
		pl.dropin = sandbox(p)
		pl.dropinPath = filepath.Join(pl.installDir, "dropins", o.appService+".service.d", fp.PolicyName+".conf")
	}

	// Where the front-facing component binds. Sidecar keeps it on loopback (a
	// same-host front proxies to it); lb/edge need a routable bind.
	loop := func(port int) string { return fmt.Sprintf("127.0.0.1:%d", port) }
	pub := func(port int) string { return fmt.Sprintf("0.0.0.0:%d", port) }
	listen := o.listen
	if listen == "" {
		listen = "0.0.0.0:80"
	}

	guardListen := loop(fp.GuardPort) // guard is internal in the full chain
	var entryPort int
	if o.minimal {
		entryPort = fp.GuardPort
	} else {
		entryPort = fp.DivertPort
	}
	switch o.front {
	case "edge", "nlb":
		pl.entryAddr = listen
	case "lb":
		pl.entryAddr = pub(entryPort)
	default:
		pl.entryAddr = loop(entryPort)
	}
	// In the minimal (guard-only) chain the guard itself is the entry point.
	if o.minimal {
		guardListen = pl.entryAddr
	}

	// Each component runs under this install's salted verb alias, so
	// /proc/<pid>/cmdline shows an opaque word, not "guard"/"divert". The unit
	// file name and Description are keyed to the same alias; nothing in the unit
	// names the role. The operator key (role -> unit) is printed at install time
	// and available any time via `<bin> footprint`.
	salt := saltOf(p)
	pl.roleUnit = map[string]string{}

	// OS-neutral component list (role, argv, its own log file). Each component
	// runs under this install's salted verb alias, so neither cmdline nor the
	// unit/service name ever spells the role; the installer prints a role->unit
	// key (also via `<bin> footprint`).
	type comp struct {
		role    string
		argv    []string
		logFile string
	}
	var comps []comp
	if o.minimal {
		comps = []comp{{"guard", []string{pl.policyPath, guardListen, o.target}, pl.guardLog}}
	} else {
		comps = []comp{
			{"guard", []string{pl.policyPath, guardListen, o.target}, pl.guardLog},
			{"honeypot", []string{pl.policyPath, loop(fp.HoneyPort), pl.profPath}, pl.tarpitLog},
			{"divert", []string{pl.policyPath, pl.entryAddr,
				fmt.Sprintf("http://127.0.0.1:%d", fp.HoneyPort),
				fmt.Sprintf("http://127.0.0.1:%d", fp.GuardPort), pl.quarantine}, pl.divertLog},
			{"defend", []string{pl.policyPath, pl.quarantine, pl.reflexLog, pl.guardLog, pl.divertLog}, pl.brainLog},
		}
		// The reflex watcher differs by OS: Linux tails Tetragon + the access log;
		// Windows tails the Sysmon channel + the IIS W3C log.
		if pl.os == "windows" {
			comps = append(comps, comp{"watchwin", []string{pl.policyPath, winSysmonChannel, o.accessLog}, pl.reflexLog})
		} else {
			comps = append(comps, comp{"watch", []string{pl.policyPath, tetragonLog, o.accessLog}, pl.reflexLog})
		}
	}

	var ps strings.Builder
	if pl.os == "windows" {
		ps.WriteString("# CHAFF Windows service install. Prefers NSSM (handles stdout->file +\n" +
			"# restart); if nssm is absent, create each service with sc.exe and a\n" +
			"# cmd /c \"... >> log 2>&1\" wrapper instead.\n$ErrorActionPreference = 'Stop'\n\n")
	}
	for _, c := range comps {
		alias := verbOf(salt, c.role)
		if pl.os == "windows" {
			svc := pl.binName + "_" + alias
			fmt.Fprintf(&ps, "# %s\n", c.role)
			fmt.Fprintf(&ps, "nssm install %s %s %s %s\n", svc, winArg(pl.binPath), alias, winArgs(c.argv))
			fmt.Fprintf(&ps, "nssm set %s AppDirectory %s\n", svc, winArg(pl.installDir))
			fmt.Fprintf(&ps, "nssm set %s AppStdout %s\n", svc, winArg(c.logFile))
			fmt.Fprintf(&ps, "nssm set %s AppStderr %s\n", svc, winArg(c.logFile))
			fmt.Fprintf(&ps, "nssm set %s AppRotateFiles 1\n", svc)
			// Run as LocalSystem: the reflex watcher must read the Sysmon channel
			// and reliably TerminateProcess an app-pool child in enforce mode; the
			// chain components need it to bind + write their logs regardless of the
			// app-pool identity.
			fmt.Fprintf(&ps, "nssm set %s ObjectName LocalSystem\n", svc)
			fmt.Fprintf(&ps, "nssm set %s Start SERVICE_AUTO_START\nStart-Service %s\n\n", svc, svc)
			pl.unitOrder = append(pl.unitOrder, svc)
			pl.roleUnit[c.role] = svc
		} else {
			name := pl.binName + "-" + alias + ".service"
			exec := alias + " " + linuxArgs(c.argv)
			pl.units[name] = unitText(pl.binName+" ("+alias+")", pl.binPath, exec, pl.logDir, pl.installDir, c.role, pl)
			pl.unitOrder = append(pl.unitOrder, name)
			pl.roleUnit[c.role] = name
		}
	}
	pl.winScript = ps.String()
	if o.minimal {
		pl.entryUnit = pl.roleUnit["guard"]
	} else {
		pl.entryUnit = pl.roleUnit["divert"]
	}
	return pl
}

// linuxArgs joins unit ExecStart args, quoting an empty or space-bearing token so
// the component still receives the exact argument count (e.g. an empty accesslog
// must appear as "" so `watch` still sees 5 args).
func linuxArgs(argv []string) string {
	out := make([]string, len(argv))
	for i, a := range argv {
		if a == "" || strings.ContainsAny(a, " \t") {
			out[i] = fmt.Sprintf("%q", a)
		} else {
			out[i] = a
		}
	}
	return strings.Join(out, " ")
}

// winArg/winArgs quote arguments for the PowerShell service-install script.
func winArg(a string) string { return `"` + strings.ReplaceAll(a, `"`, `""`) + `"` }
func winArgs(argv []string) string {
	out := make([]string, len(argv))
	for i, a := range argv {
		out[i] = winArg(a)
	}
	return strings.Join(out, " ")
}

// unitText renders one systemd unit. The data-plane components log as JSON
// lines to their own file in the salted log dir; defend reads those files.
func unitText(desc, binPath, exec, logDir, installDir, suffix string, pl installPlan) string {
	logFile := map[string]string{
		"guard": pl.guardLog, "honeypot": pl.tarpitLog, "divert": pl.divertLog,
		"defend": pl.brainLog, "watch": pl.reflexLog,
	}[suffix]
	stdout := "journal"
	if logFile != "" {
		stdout = "append:" + logFile
	}
	return fmt.Sprintf(`[Unit]
Description=%s
After=network.target

[Service]
ExecStart=%s %s
Restart=always
RestartSec=2
# PoC: runs as root for Tetragon-log read + log/profile write. Production should
# use a dedicated least-privileged user with LogsDirectory=/StateDirectory=.
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=%s %s
StandardOutput=%s
StandardError=journal

[Install]
WantedBy=multi-user.target
`, desc, binPath, exec, logDir, installDir, stdout)
}

// frontSnippet is the operator-facing wiring hint, in the detected front's own
// config syntax. e = the address the front should send traffic to.
func frontSnippet(pl installPlan, note string) string {
	e := pl.entryAddr
	if pl.frontKind == "edge" {
		return fmt.Sprintf("CHAFF is the edge: %s binds %s directly (no separate front needed).\n     %s",
			pl.entryUnit, e, note)
	}
	if pl.frontKind == "nlb" {
		return fmt.Sprintf("behind an NLB: %s binds %s and reads the PROXY header for the client IP.\n"+
			"     On the NLB target group, enable 'Proxy protocol v2' and target this host:%s.",
			pl.entryUnit, e, strings.TrimPrefix(e, "0.0.0.0:"))
	}
	switch pl.frontName {
	case "nginx":
		return fmt.Sprintf("point nginx at CHAFF (in your server block):\n"+
			"       location / {\n"+
			"           proxy_pass http://%s;\n"+
			"           proxy_set_header X-Real-IP $remote_addr;\n"+
			"           proxy_set_header X-Request-Id $request_id;\n"+
			"       }", e)
	case "apache":
		return fmt.Sprintf("point Apache at CHAFF (a2enmod proxy proxy_http; in the VirtualHost):\n"+
			"       ProxyPreserveHost On\n"+
			"       ProxyPass        / http://%s/\n"+
			"       ProxyPassReverse / http://%s/\n"+
			"       # mod_proxy adds X-Forwarded-For automatically (CHAFF reads it)", e, e)
	case "caddy":
		return fmt.Sprintf("point Caddy at CHAFF (in the site block):\n"+
			"       reverse_proxy %s\n"+
			"       # Caddy sets X-Forwarded-For automatically", e)
	case "haproxy":
		return fmt.Sprintf("point HAProxy at CHAFF (backend):\n"+
			"       backend chaff\n"+
			"           option forwardfor\n"+
			"           server chaff %s", e)
	case "traefik":
		return fmt.Sprintf("point your Traefik service at http://%s; Traefik forwards X-Forwarded-For by default.", e)
	case "iis":
		return fmt.Sprintf("point IIS at CHAFF via ARR (install URL Rewrite + ARR; enable the proxy):\n"+
			"       <!-- web.config, in <system.webServer><rewrite><rules> -->\n"+
			"       <rule name=\"chaff\" stopProcessing=\"true\">\n"+
			"         <match url=\"(.*)\" />\n"+
			"         <action type=\"Rewrite\" url=\"http://%s/{R:1}\" />\n"+
			"       </rule>\n"+
			"       In ARR proxy settings, enable 'Preserve client IP in X-Forwarded-For'.", e)
	default:
		return fmt.Sprintf("point your front at http://%s and pass the real client IP.\n     %s", e, note)
	}
}

func install(args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	o := installOpts{}
	fs.StringVar(&o.target, "target", "http://127.0.0.1:3000", "upstream URL of the real app the guard proxies to")
	fs.StringVar(&o.front, "front", "auto", "topology: auto (detect) | sidecar | lb | edge | nlb (PROXY protocol, e.g. AWS NLB)")
	fs.StringVar(&o.trustedProxies, "trusted-proxies", "", "lb mode: comma-separated CIDRs; trust forwarded headers only from these peers")
	fs.StringVar(&o.binary, "binary", "", "override the sandboxed origin binary for reflex match (default: from the learned stack)")
	fs.StringVar(&o.mode, "mode", "", "override policy mode: monitor | enforce (default: keep learned monitor)")
	fs.StringVar(&o.appService, "app-service", "", "systemd unit of the protected app, to attach the sandbox drop-in")
	fs.StringVar(&o.dir, "dir", "", "override install dir (default: salt-derived footprint dir)")
	fs.StringVar(&o.logDir, "log-dir", "", "override the component log dir (default: salt-derived under /var/log)")
	fs.StringVar(&o.listen, "listen", "", "public bind for edge mode (default 0.0.0.0:80)")
	fs.StringVar(&o.accessLog, "access-log", "", "front access log for the reflex watcher (optional; IIS W3C log on Windows)")
	fs.StringVar(&o.osOverride, "os", "", "cross-generate artifacts for another OS: linux | windows (default: this host)")
	fs.BoolVar(&o.minimal, "minimal", false, "guard-only: just the inline data guard, no divert/honeypot/defend/watch")
	fs.BoolVar(&o.activate, "activate", false, "also load the reflex sensor policy and enable+start the services (needs admin/root)")
	fs.BoolVar(&o.dryRun, "dry-run", false, "print the full plan, write nothing and start nothing")
	// WEBROOT is the first argument; flags follow it (Go's flag package stops at
	// the first positional, so the webroot cannot sit after the flags).
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		return fmt.Errorf("usage: chaff install WEBROOT [--target URL] [--front sidecar|lb|edge|nlb] [--trusted-proxies CIDR,...] [--os linux|windows] [--mode monitor|enforce] [--app-service NAME] [--dir DIR] [--log-dir DIR] [--minimal] [--activate] [--dry-run]")
	}
	o.webroot = args[0]
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch o.front {
	case "auto", "sidecar", "lb", "edge", "nlb":
	default:
		return fmt.Errorf("--front must be auto, sidecar, lb, edge or nlb, got %q", o.front)
	}
	if o.mode != "" && o.mode != "monitor" && o.mode != "enforce" {
		return fmt.Errorf("--mode must be monitor or enforce, got %q", o.mode)
	}
	if o.osOverride != "" && o.osOverride != "linux" && o.osOverride != "windows" {
		return fmt.Errorf("--os must be linux or windows, got %q", o.osOverride)
	}
	if fi, err := os.Stat(o.webroot); err != nil || !fi.IsDir() {
		return fmt.Errorf("webroot %q is not a readable directory", o.webroot)
	}
	binSrc, err := os.Executable()
	if err != nil {
		return fmt.Errorf("cannot locate the running binary to install: %w", err)
	}

	// 1. Learn into a staging dir, then fold operator overrides into the policy.
	stage, err := os.MkdirTemp("", "chaff-install-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := learn(o.webroot, stage, o.accessLog); err != nil {
		return fmt.Errorf("learn: %w", err)
	}
	p, err := load(filepath.Join(stage, "policy.yaml"))
	if err != nil {
		return fmt.Errorf("load learned policy: %w", err)
	}
	// Resolve the front: detect the running/installed one unless forced.
	detected := detectFrontName()
	origFront := o.front
	var trusted []string
	for _, c := range strings.Split(o.trustedProxies, ",") {
		if c = strings.TrimSpace(c); c != "" {
			trusted = append(trusted, c)
		}
	}
	var prof frontProfile
	switch o.front {
	case "auto":
		prof = profileFor(detected)
		prof.trusted = trusted
	case "sidecar":
		prof = frontProfile{name: detected, kind: "sidecar"}
	case "lb":
		prof = frontProfile{name: detected, kind: "lb", header: "X-Forwarded-For", hops: 1, trusted: trusted}
	case "edge":
		prof = frontProfile{kind: "edge"}
	case "nlb":
		prof = frontProfile{name: "nlb", kind: "nlb", proxy: true}
	}
	o.front, o.frontName = prof.kind, prof.name
	switch {
	case origFront == "auto" && prof.name != "":
		fmt.Printf("front: auto-detected %s -> %s mode\n", prof.name, prof.kind)
	case origFront == "auto":
		fmt.Printf("front: none detected -> edge mode (CHAFF is the public entry)\n")
	default:
		fmt.Printf("front: %s mode (forced)\n", prof.kind)
	}

	if o.binary != "" {
		p.Binary = o.binary
	} else if p.Binary == "/usr/sbin/apache2" {
		p.Binary = apacheBinary() // resolve Debian apache2 vs RHEL httpd on this host
	}
	if o.mode != "" {
		p.Mode = o.mode
	}
	note := applyTopology(&p, prof)
	finalPolicy, err := yaml.Marshal(p)
	if err != nil {
		return err
	}
	if _, err := loadBytes(finalPolicy); err != nil { // validate the merged policy before we commit it
		return fmt.Errorf("merged policy is invalid: %w", err)
	}

	pl := buildInstallPlan(p, o)
	hasSensor := reflexAvailable(pl.os)

	if o.dryRun {
		printPlan(pl, o, note, finalPolicy, hasSensor)
		return nil
	}

	// 2. Lay down the install dir: binary, policy, profile, reflex sensor config.
	for _, d := range []string{pl.installDir, pl.logDir} {
		if err := os.MkdirAll(d, 0750); err != nil {
			return err
		}
	}
	// Pre-create the component logs (without truncating existing ones) so the
	// defender's tail attaches immediately — in particular the reflex log, which
	// nothing writes to until the sensor is present.
	for _, lg := range []string{pl.reflexLog, pl.guardLog, pl.divertLog, pl.tarpitLog, pl.brainLog} {
		if f, err := os.OpenFile(lg, os.O_CREATE|os.O_WRONLY, 0640); err == nil {
			f.Close()
		}
	}
	if err := copyFile(binSrc, pl.binPath, 0755); err != nil {
		return fmt.Errorf("install binary: %w", err)
	}
	if err := os.WriteFile(pl.policyPath, finalPolicy, 0640); err != nil {
		return err
	}
	if err := copyFile(filepath.Join(stage, "honeypot-profile.json"), pl.profPath, 0640); err != nil {
		return err
	}

	unitDir := filepath.Join(pl.installDir, "units")
	if err := os.MkdirAll(unitDir, 0750); err != nil {
		return err
	}
	if pl.os == "windows" {
		// Windows reflex sensor = Sysmon config; services = the PowerShell script.
		if err := os.WriteFile(pl.sysmonPath, []byte(pl.sysmonCfg), 0640); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(unitDir, "install-services.ps1"), []byte(pl.winScript), 0644); err != nil {
			return err
		}
	} else {
		// Linux reflex = Tetragon policies; services = systemd units + sandbox drop-in.
		for _, w := range []struct {
			path string
			data []byte
		}{{pl.enfPath, pl.enfYAML}, {pl.denPath, pl.denYAML}, {pl.selfPath, pl.selfYAML}} {
			if err := os.WriteFile(w.path, w.data, 0640); err != nil {
				return err
			}
		}
		if pl.dropin != "" {
			if err := os.MkdirAll(filepath.Dir(pl.dropinPath), 0750); err != nil {
				return err
			}
			if err := os.WriteFile(pl.dropinPath, []byte(pl.dropin), 0640); err != nil {
				return err
			}
		}
		for name, text := range pl.units {
			if err := os.WriteFile(filepath.Join(unitDir, name), []byte(text), 0644); err != nil {
				return err
			}
		}
	}

	// Record the resolved plan so `status` and `uninstall` need no re-supplied
	// flags. Best-effort: a failure here must not fail an otherwise-good install.
	if err := writeManifest(pl.installDir, manifestFrom(pl, o, p.Mode, pl.fp.PolicyName)); err != nil {
		fmt.Printf("  warn: could not write install manifest: %v\n", err)
	}

	fmt.Printf("installed to %s (footprint %q, ports %d/%d/%d)\n",
		pl.installDir, pl.fp.PolicyName, pl.fp.GuardPort, pl.fp.DivertPort, pl.fp.HoneyPort)
	sensor := sensorName(pl.os)
	if hasSensor {
		fmt.Printf("%s detected: kernel reflexes available.\n", sensor)
	} else {
		fmt.Printf("%s NOT detected: data plane deployed, KERNEL REFLEXES OFF until %s is installed.\n", sensor, sensor)
	}

	if o.activate {
		if err := activate(pl, unitDir, o, hasSensor); err != nil {
			return fmt.Errorf("activate: %w", err)
		}
		if hasSensor {
			fmt.Printf("activated: %s policy loaded, services enabled and started.\n", sensor)
		} else {
			fmt.Printf("activated: services enabled and started; %s policy NOT loaded.\n", sensor)
		}
		if mf, ok, _ := readManifest(pl.installDir); ok {
			activationSummary(mf)
		}
	}
	printNextSteps(pl, o, note, unitDir, hasSensor)
	return nil
}

// sensorName is the reflex sensor engine for the target OS.
func sensorName(goos string) string {
	if goos == "windows" {
		return "Sysmon"
	}
	return "Tetragon"
}

// activate loads the reflex sensor policy and enables+starts the services.
// Best-effort per step; a missing tool is reported, not fatal, so a partial host
// still gets what it can. Only ever runs on the matching host (guarded by
// runtime.GOOS in install()'s caller path).
func activate(pl installPlan, unitDir string, o installOpts, hasSensor bool) error {
	run := func(name string, arg ...string) {
		cmd := exec.Command(name, arg...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Printf("  warn: %s %s: %v\n", name, strings.Join(arg, " "), err)
		}
	}
	if pl.os == "windows" {
		if hasSensor {
			run("sysmon", "-accepteula", "-c", pl.sysmonPath)
		}
		run("powershell", "-ExecutionPolicy", "Bypass", "-File", filepath.Join(unitDir, "install-services.ps1"))
		return nil
	}
	if hasSensor {
		run("tetra", "tracingpolicy", "add", pl.enfPath)
		run("tetra", "tracingpolicy", "add", pl.denPath)
		run("tetra", "tracingpolicy", "add", pl.selfPath) // self-tamper watch
	}
	for _, name := range pl.unitOrder {
		run("cp", filepath.Join(unitDir, name), filepath.Join("/etc/systemd/system", name))
	}
	if pl.dropin != "" {
		dst := filepath.Join("/etc/systemd/system", o.appService+".service.d", filepath.Base(pl.dropinPath))
		run("mkdir", "-p", filepath.Dir(dst))
		run("cp", pl.dropinPath, dst)
	}
	run("systemctl", "daemon-reload")
	for _, name := range pl.unitOrder {
		run("systemctl", "enable", "--now", name)
	}
	return nil
}

func printPlan(pl installPlan, o installOpts, note string, policy []byte, hasSensor bool) {
	fmt.Printf("DRY RUN — nothing written.\n\ntarget OS:   %s\ninstall dir: %s\nlog dir:     %s\nbinary:      %s\nfootprint:   policy=%s ports guard=%d divert=%d honeypot=%d\n%-9s    %s\n\n",
		pl.os, pl.installDir, pl.logDir, pl.binPath, pl.fp.PolicyName, pl.fp.GuardPort, pl.fp.DivertPort, pl.fp.HoneyPort,
		strings.ToLower(sensorName(pl.os))+":", sensorStatus(pl.os, hasSensor))
	fmt.Printf("policy.yaml (merged, mode=%s):\n%s\n", planMode(policy), indent(string(policy)))
	if pl.os == "windows" {
		fmt.Printf("sysmon-config.xml:\n%s\n", indent(pl.sysmonCfg))
		fmt.Printf("install-services.ps1:\n%s\n", indent(pl.winScript))
	} else {
		fmt.Println("systemd units:")
		for _, name := range pl.unitOrder {
			fmt.Printf("  --- %s ---\n%s\n", name, indent(pl.units[name]))
		}
	}
	printNextSteps(pl, o, note, filepath.Join(pl.installDir, "units"), hasSensor)
}

func sensorStatus(goos string, has bool) string {
	s := sensorName(goos)
	if has {
		return "detected — kernel reflexes available"
	}
	return "NOT detected — kernel reflexes OFF until " + s + " is installed"
}

// tetraStatus is kept for the Linux-only status string used by tests.
func tetraStatus(hasTetra bool) string { return sensorStatus("linux", hasTetra) }

func printNextSteps(pl installPlan, o installOpts, note, unitDir string, hasSensor bool) {
	fmt.Println("\nnext steps:")
	fmt.Printf("  1. plant canaries in your real datastore:  %s canaries %s\n", pl.binPath, pl.policyPath)
	fmt.Printf("  2. %s\n", frontSnippet(pl, note))
	if !o.activate {
		if pl.os == "windows" {
			fmt.Printf("  3. install services (as admin):  powershell -ExecutionPolicy Bypass -File %s\n", filepath.Join(unitDir, "install-services.ps1"))
			if hasSensor {
				fmt.Printf("     load the sensor:  sysmon -accepteula -c %s\n", pl.sysmonPath)
			}
		} else {
			fmt.Printf("  3. activate:  cp %s/*.service /etc/systemd/system/ && systemctl daemon-reload && systemctl enable --now %s\n", unitDir, strings.Join(pl.unitOrder, " "))
			if hasSensor {
				fmt.Printf("     load reflexes:  tetra tracingpolicy add %s && tetra tracingpolicy add %s && tetra tracingpolicy add %s\n", pl.enfPath, pl.denPath, pl.selfPath)
			}
			if pl.dropin != "" {
				fmt.Printf("     app sandbox:  install %s under /etc/systemd/system/%s.service.d/ and daemon-reload\n", pl.dropinPath, o.appService)
			}
		}
	}
	if pl.frontName == "apache" {
		fmt.Printf("  !  Apache front: verify the policy 'binary:' matches the real origin process -\n")
		fmt.Printf("     Apache serving the site itself (mod_php/static) => the apache binary;\n")
		fmt.Printf("     Apache reverse-proxying to an app => that app's binary (override with --binary).\n")
	}
	if !hasSensor {
		if pl.os == "windows" {
			fmt.Printf("  !  Sysmon not found: the data plane is deployed but KERNEL REFLEXES ARE OFF.\n")
			fmt.Printf("     Install Sysmon, then:  sysmon -accepteula -c %s\n", pl.sysmonPath)
			fmt.Printf("     (the config is already written; the watch service picks the channel up with no re-install.)\n")
		} else {
			fmt.Printf("  !  Tetragon not found: the data plane is deployed but KERNEL REFLEXES ARE OFF.\n")
			fmt.Printf("     Install Tetragon + the tetra CLI, then:  tetra tracingpolicy add %s && tetra tracingpolicy add %s && tetra tracingpolicy add %s\n", pl.enfPath, pl.denPath, pl.selfPath)
			fmt.Printf("     (the policies are already written; the watch service picks them up with no re-install.)\n")
		}
	}
	if pl.os == "windows" && o.appService != "" {
		fmt.Printf("  !  --app-service is a systemd sandbox and does not apply on Windows; harden the\n")
		fmt.Printf("     IIS app-pool identity + the self-tamper watch instead.\n")
	}
	fmt.Printf("  4. watch incidents in %s, then flip the policy to enforce when clean (currently %s).\n",
		pl.logDir, planModeOf(o))
	// Operator key: the units carry opaque salted names, so print role -> unit.
	if len(pl.roleUnit) > 0 {
		fmt.Printf("  %s (role -> service; names are salted, so this is the key):\n", map[bool]string{true: "services", false: "units"}[pl.os == "windows"])
		for _, role := range []string{"divert", "guard", "honeypot", "defend", "watch", "watchwin"} {
			if name := pl.roleUnit[role]; name != "" {
				fmt.Printf("     %-9s %s\n", role, name)
			}
		}
		fmt.Printf("     (recover any time with: %s footprint %s)\n", pl.binPath, pl.policyPath)
	}
}

func planModeOf(o installOpts) string {
	if o.mode != "" {
		return o.mode
	}
	return "monitor (learned default)"
}

func planMode(policy []byte) string {
	for _, line := range strings.Split(string(policy), "\n") {
		if strings.HasPrefix(line, "mode:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "mode:"))
		}
	}
	return "?"
}

func indent(s string) string {
	return "    " + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n    ")
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Chmod(mode); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
