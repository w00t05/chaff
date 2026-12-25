// Command chaff: PoC agent core.
//
//	chaff gen     policy.yaml                       -> Tetragon TracingPolicy on stdout
//	chaff genself policy.yaml                       -> self-tamper watch policy on stdout
//	chaff genwin  policy.yaml                       -> Windows Sysmon sensor config on stdout
//	chaff watch    policy.yaml tetragon.log access.log      -> incidents as JSON lines on stdout
//	chaff watchwin policy.yaml sysmon-channel iis-w3c.log   -> same, from the Windows/IIS sensor
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Policy struct {
	Service      string           `yaml:"service"`
	Binary       string           `yaml:"binary"`
	Mode         string           `yaml:"mode"`
	Seed         string           `yaml:"seed"` // per-install uniqueness; empty = derive from host+service
	AllowExec    []string         `yaml:"allow_exec"`
	AllowWrite   []string         `yaml:"allow_write"`
	AllowConnect []string         `yaml:"allow_connect"`
	Decoys       []string         `yaml:"decoys"`
	HidePaths    []string         `yaml:"hide_paths"`    // made unreadable to the service
	HoneyDomains []string         `yaml:"honey_domains"` // force fake-customer email domains (empty = each record's locale mix)
	HoneyLocales []string         `yaml:"honey_locales"` // country mix for fake customers, weighted by repetition (empty = default intl mix)
	Data         DataPolicy       `yaml:"data"`
	Tarpit       *TarpitConfig    `yaml:"tarpit"`
	Defender     *DefenderConfig  `yaml:"defender"`
	Footprint    *FootprintConfig `yaml:"footprint"`
	Budget       *BudgetConfig    `yaml:"exfil_budget"`
	Frontend     *FrontendConfig  `yaml:"frontend"`
}

type m = map[string]any

func load(path string) (p Policy, err error) {
	f, err := os.Open(path)
	if err != nil {
		return p, err
	}
	defer f.Close()
	return loadReader(f)
}

// loadBytes decodes and validates a policy from memory (used by the installer to
// verify a merged policy before committing it to disk).
func loadBytes(b []byte) (Policy, error) { return loadReader(strings.NewReader(string(b))) }

// isAbsBinaryPath accepts both a Unix absolute path (/opt/chaff) and a Windows
// one (C:\chaff\chaff.exe or C:/chaff), so a Windows policy is not rejected. The
// field only feeds the Linux Tetragon matchBinaries selector; it is unused by the
// Windows reflex, but the policy must still load on Windows.
func isAbsBinaryPath(p string) bool {
	if strings.HasPrefix(p, "/") {
		return true
	}
	if len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return false
}

func loadReader(r io.Reader) (p Policy, err error) {
	d := yaml.NewDecoder(r)
	d.KnownFields(true) // a typo must not silently weaken a policy
	if err = d.Decode(&p); err != nil {
		return p, err
	}
	if p.Service == "" || !isAbsBinaryPath(p.Binary) {
		return p, fmt.Errorf("service and an absolute binary path are required")
	}
	if p.Data.MaxPerClient > 0 && p.Data.WindowMinutes <= 0 {
		return p, fmt.Errorf("data.window_minutes is required with max_per_client")
	}
	if p.Mode != "monitor" && p.Mode != "enforce" {
		return p, fmt.Errorf("mode must be monitor or enforce, got %q", p.Mode)
	}
	return p, nil
}

// hook denies (or only reports) a kernel call unless its argument is allowlisted.
func hook(p Policy, call string, args []m, match []m) m {
	action := m{"action": "Post"}
	if p.Mode == "enforce" {
		action = m{"action": "Override", "argError": -1}
	}
	sel := m{
		"matchBinaries": []m{{"operator": "In", "values": []string{p.Binary}}},
		"matchActions":  []m{action},
	}
	if len(match) > 0 {
		sel["matchArgs"] = match
	}
	return m{"call": call, "syscall": false, "args": args, "selectors": []m{sel}}
}

func generate(p Policy) m {
	var execM, connM []m
	writeM := []m{{"index": 1, "operator": "Mask", "values": []string{"2"}}} // MAY_WRITE
	if len(p.AllowExec) > 0 {
		execM = []m{{"index": 0, "operator": "NotEqual", "values": p.AllowExec}}
	}
	if len(p.AllowWrite) > 0 {
		writeM = append(writeM, m{"index": 0, "operator": "NotPrefix", "values": p.AllowWrite})
	}
	connM = []m{{"index": 1, "operator": "Family", "values": []string{"AF_INET", "AF_INET6"}}}
	if len(p.AllowConnect) > 0 {
		connM = append(connM, m{"index": 1, "operator": "NotSAddr", "values": p.AllowConnect})
	}
	return m{
		"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicy",
		"metadata": m{"name": footprintOf(p).PolicyName},
		"spec": m{"kprobes": []m{
			hook(p, "security_bprm_check", []m{{"index": 0, "type": "linux_binprm"}}, execM),
			hook(p, "security_file_permission", []m{{"index": 0, "type": "file"}, {"index": 1, "type": "int"}}, writeM),
			hook(p, "security_socket_connect", []m{{"index": 0, "type": "socket"}, {"index": 1, "type": "sockaddr"}}, connM),
		}},
	}
}

// generateDenied reports file calls the sandbox refused. Those fail before the
// LSM hooks run, so they are only visible as syscall return codes.
func generateDenied(p Policy) m {
	var probes []m
	for _, c := range []struct {
		call string
		path int
	}{{"sys_openat", 1}, {"sys_rename", 0}, {"sys_renameat2", 1}, {"sys_unlink", 0}, {"sys_unlinkat", 1}, {"sys_truncate", 0}} {
		probes = append(probes, m{"call": c.call, "syscall": true, "return": true,
			"args":      []m{{"index": c.path, "type": "string"}},
			"returnArg": m{"index": 0, "type": "int"},
			"selectors": []m{{
				"matchBinaries":   []m{{"operator": "In", "values": []string{p.Binary}}},
				"matchReturnArgs": []m{{"index": 0, "operator": "Equal", "values": []string{"-30", "-13"}}}, // EROFS, EACCES
			}}})
	}
	return m{"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicy",
		"metadata": m{"name": footprintOf(p).PolicyName + "-denied"}, "spec": m{"kprobes": probes}}
}

// generateSelf is the self-tamper watch: any binary OTHER than CHAFF's own that
// writes inside CHAFF's install or log dirs is reported. It is detect-only
// (Post, never Override) — the value is the alarm, blocking a root attacker is
// futile, and an accidental Override could brick CHAFF writing its own state.
// CHAFF's own binary is excluded so its logging and quarantine writes don't
// self-trip. This turns "the attacker found CHAFF" into "the attacker tripped CHAFF".
func generateSelf(p Policy) m {
	fp := footprintOf(p)
	return selfPolicy(fp.PolicyName, fp.InstallDir+"/"+fp.BinaryName, fp.InstallDir, fp.LogDir)
}

// selfPolicy is factored out so the installer can pass the actual install/log
// dirs (which --dir may have overridden), not just the salt-derived defaults.
func selfPolicy(polName, selfBin, installDir, logDir string) m {
	sel := m{
		"matchBinaries": []m{{"operator": "NotIn", "values": []string{selfBin}}},
		"matchArgs": []m{
			{"index": 0, "operator": "Prefix", "values": []string{installDir + "/", logDir + "/"}},
			{"index": 1, "operator": "Mask", "values": []string{"2"}}, // MAY_WRITE
		},
		"matchActions": []m{{"action": "Post"}},
	}
	return m{"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicy",
		"metadata": m{"name": polName + "-self"},
		"spec": m{"kprobes": []m{{
			"call": "security_file_permission", "syscall": false,
			"args":      []m{{"index": 0, "type": "file"}, {"index": 1, "type": "int"}},
			"selectors": []m{sel},
		}}}}
}

// sandbox renders a systemd drop-in. A read-only mount covers create, rename,
// truncate and delete, which the file_permission hook does not see.
func sandbox(p Policy) string {
	var b strings.Builder
	b.WriteString("[Service]\nNoNewPrivileges=yes\nPrivateTmp=yes\nProtectHome=yes\nProtectSystem=strict\n")
	for _, w := range p.AllowWrite {
		if !strings.HasPrefix(w, "/dev/") {
			fmt.Fprintf(&b, "ReadWritePaths=%s\n", strings.TrimSuffix(w, "/"))
		}
	}
	for _, h := range p.HidePaths {
		fmt.Fprintf(&b, "InaccessiblePaths=-%s\n", h)
	}
	return b.String()
}

// checkLoaded fails unless Tetragon reports the policy enabled, in enforcing
// mode when asked for. A rejected policy otherwise leaves the host unprotected.
func checkLoaded(p Policy, list string) error {
	name := footprintOf(p).PolicyName
	for _, l := range strings.Split(list, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || f[1] != name {
			continue
		}
		if f[3] != "enabled" {
			return fmt.Errorf("NOT PROTECTED: policy state is %q", f[3])
		}
		if p.Mode == "enforce" && !strings.Contains(" "+strings.Join(f, " ")+" ", " enforce ") {
			return fmt.Errorf("NOT PROTECTED: policy loaded but not enforcing")
		}
		return nil
	}
	return fmt.Errorf("NOT PROTECTED: policy is not loaded")
}

type Request struct {
	Time   float64 `json:"time"` // completion time, epoch seconds
	Dur    float64 `json:"duration"`
	ID     string  `json:"id"`
	IP     string  `json:"ip"`
	Method string  `json:"method"`
	URI    string  `json:"uri"`
	Status int     `json:"status"`
	CT     string  `json:"ct"`
}

type Incident struct {
	Time     time.Time `json:"time"`
	Service  string    `json:"service"`
	Kind     string    `json:"kind"`
	Blocked  bool      `json:"blocked"`
	Detail   string    `json:"detail"`
	PID      int       `json:"pid,omitempty"`      // the actor process, when the sensor names one (Windows)
	Requests []Request `json:"candidate_requests"` // >1 means attribution is ambiguous
}

func parseIncident(line []byte) (Incident, bool) {
	var i Incident
	if len(line) == 0 || json.Unmarshal(line, &i) != nil || i.Kind == "" {
		return i, false
	}
	return i, true
}

func jsonEncoder() func(any) {
	enc := json.NewEncoder(os.Stdout)
	return func(v any) { enc.Encode(v) }
}

type kevent struct {
	Time   time.Time `json:"time"`
	Kprobe *struct {
		Function string `json:"function_name"`
		Action   string `json:"action"`
		Policy   string `json:"policy_name"`
		Args     []m    `json:"args"`
	} `json:"process_kprobe"`
}

var kinds = map[string]string{
	"security_bprm_check":      "unexpected_exec",
	"security_file_permission": "unexpected_write",
	"security_socket_connect":  "unexpected_connection",
}

func parseKernel(p Policy, name string, line []byte) *Incident {
	var e kevent
	if json.Unmarshal(line, &e) != nil || e.Kprobe == nil || !strings.HasPrefix(e.Kprobe.Policy, name) {
		return nil
	}
	b, _ := json.Marshal(e.Kprobe.Args)
	if e.Kprobe.Policy == name+"-denied" {
		return &Incident{Time: e.Time, Service: p.Service, Kind: "denied_file_access", Blocked: true,
			Detail: e.Kprobe.Function + " " + string(b)}
	}
	if e.Kprobe.Policy == name+"-self" {
		return &Incident{Time: e.Time, Service: p.Service, Kind: "self_tamper", Blocked: false,
			Detail: "write to the agent's own files: " + e.Kprobe.Function + " " + string(b)}
	}
	if e.Kprobe.Policy != name {
		return nil
	}
	return &Incident{Time: e.Time, Service: p.Service, Kind: kinds[e.Kprobe.Function],
		Blocked: e.Kprobe.Action == "KPROBE_ACTION_OVERRIDE", Detail: string(b)}
}

// during returns requests in flight at t. nginx rounds to 1ms, hence the slack.
func during(reqs []Request, t time.Time) (out []Request) {
	return duringWithin(reqs, t, 0.005) // nginx logs sub-ms; 5ms covers its rounding
}

// duringWithin returns requests in flight at t, with a per-front slack: nginx is
// sub-millisecond, but IIS W3C logs to whole-second precision, so the Windows
// path needs ~1s of tolerance around the logged completion time.
func duringWithin(reqs []Request, t time.Time, slack float64) (out []Request) {
	ts := float64(t.UnixNano()) / 1e9
	for _, r := range reqs {
		if ts >= r.Time-r.Dur-slack && ts <= r.Time+slack {
			out = append(out, r)
		}
	}
	return out
}

func tail(path string, out chan<- []byte) {
	var f *os.File
	for first := true; ; first = false {
		var err error
		if f, err = os.Open(path); err == nil {
			if first { // existing log: skip history so restarts do not re-alert
				f.Seek(0, io.SeekEnd)
			}
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	r := bufio.NewReader(f)
	const maxLine = 1 << 20 // 1 MiB: cap one log line so a newline-less stream can't grow buf forever
	var buf []byte
	for {
		b, err := r.ReadBytes('\n')
		if len(buf) < maxLine { // once at the cap, drop the rest of an over-long line
			if room := maxLine - len(buf); len(b) > room {
				b = b[:room] // truncated line fails to parse downstream and is ignored
			}
			buf = append(buf, b...)
		}
		if err == io.EOF {
			time.Sleep(50 * time.Millisecond)
			continue
		} else if err != nil {
			log.Fatalf("read %s: %v", path, err)
		}
		out <- buf
		buf = nil
	}
}

func watch(p Policy, klog, alog string) {
	polName := footprintOf(p).PolicyName
	kc, ac := make(chan []byte, 256), make(chan []byte, 256)
	go tail(klog, kc)
	// The access log adds request context to kernel-reflex incidents, but it is
	// front-specific (nginx format). It is optional: without it, kernel incidents
	// are still reported (minus request attribution), and the guard remains the
	// front-agnostic source of request-level truth.
	if alog != "" {
		go tail(alog, ac)
	}
	decoy := map[string]bool{}
	for _, d := range p.Decoys {
		decoy[d] = true
	}
	type held struct {
		inc *Incident
		due time.Time
	}
	var reqs []Request
	var pending []held
	enc := json.NewEncoder(os.Stdout)
	tick := time.NewTicker(100 * time.Millisecond)
	for {
		select {
		case l := <-kc:
			if i := parseKernel(p, polName, l); i != nil {
				// Access log lines appear only once the request finishes, so wait.
				pending = append(pending, held{i, time.Now().Add(2 * time.Second)})
			}
		case l := <-ac:
			var r Request
			if json.Unmarshal(l, &r) != nil {
				continue
			}
			if reqs = append(reqs, r); len(reqs) > 10000 {
				reqs = append([]Request(nil), reqs[5000:]...)
			}
			if decoy[strings.SplitN(r.URI, "?", 2)[0]] {
				enc.Encode(Incident{Time: time.UnixMilli(int64(r.Time * 1000)), Service: p.Service,
					Kind: "decoy_touched", Detail: r.URI, Requests: []Request{r}})
			}
		case now := <-tick.C:
			var keep []held
			for _, h := range pending {
				if now.Before(h.due) {
					keep = append(keep, h)
					continue
				}
				h.inc.Requests = during(reqs, h.inc.Time)
				enc.Encode(h.inc)
			}
			pending = keep
		}
	}
}

// printUsage prints grouped, operator-first help. The plumbing verbs the
// systemd units call (guard/divert/honeypot/defend/watch...) are summarized
// under "advanced", not listed one by one, so a sysadmin sees the five commands
// they actually run, not fifteen.
func printUsage(w io.Writer) {
	fmt.Fprint(w, `chaff — Counter-Hostile AI Fabrication Framework

Day-to-day commands:
  chaff install WEBROOT [flags]   set up CHAFF in front of a site (writes a plan;
                                  add --activate to start it, --dry-run to preview)
  chaff status POLICY             is it working? services, ports, reflexes, incidents
  chaff uninstall POLICY [--yes]  clean teardown (prints the plan; --yes to run it)
  chaff canaries POLICY           print this install's canaries to plant in your datastore
  chaff verify POLICY [FILE]      scan a dump/paste for this install's honeytokens
  chaff footprint POLICY          recover this install's salted names, ports and role->unit map
  chaff help                      this message

Common install flags:
  --target URL          upstream app the guard proxies to (default http://127.0.0.1:3000)
  --mode monitor|enforce  start in monitor (default), flip to enforce once tuned
  --front auto|sidecar|lb|edge|nlb   topology (auto-detects nginx/Apache/Caddy/... )
  --app-service NAME    systemd unit of the app, to attach the hardening sandbox
  --activate            also load reflexes and enable+start the services
  --dry-run             print the full plan and write nothing

Advanced (run by the generated service units, rarely by hand):
  learn, gen, gendenied, genself, genwin, sandbox, check,
  guard, divert, honeypot, defend, watch, watchwin

Start in monitor mode, watch `+"`chaff status`"+` and the incident logs on real traffic,
then re-run install with --mode enforce.
`)
}

func main() {
	if len(os.Args) < 2 {
		printUsage(stderr)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "help", "-h", "--help", "-help":
		printUsage(os.Stdout)
		return
	case "install":
		if err := install(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	case "learn":
		if len(os.Args) < 4 {
			log.Fatal("usage: chaff learn WEBROOT OUTDIR [ACCESS_LOG]")
		}
		al := ""
		if len(os.Args) > 4 {
			al = os.Args[4]
		}
		if err := learn(os.Args[2], os.Args[3], al); err != nil {
			log.Fatal(err)
		}
		return
	case "status":
		status(os.Args[2:])
		return
	case "uninstall":
		uninstall(os.Args[2:])
		return
	}
	if len(os.Args) < 3 {
		printUsage(stderr)
		os.Exit(2)
	}
	p, err := load(os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	// A long-running component may be invoked under this install's salted verb
	// alias (what the units use); map it back to the canonical verb. Plaintext
	// verbs pass through unchanged.
	verb := os.Args[1]
	if c, ok := resolveVerb(p, verb); ok {
		verb = c
	}
	switch {
	case verb == "defend" && len(os.Args) >= 4:
		runDefender(p, os.Args[3], os.Args[4:], false)
	case verb == "defend-batch" && len(os.Args) >= 4:
		runDefender(p, os.Args[3], os.Args[4:], true)
	case verb == "gen":
		e := yaml.NewEncoder(os.Stdout)
		if err := e.Encode(generate(p)); err != nil {
			log.Fatal(err)
		}
	case verb == "gendenied":
		if err := yaml.NewEncoder(os.Stdout).Encode(generateDenied(p)); err != nil {
			log.Fatal(err)
		}
	case verb == "genself": // self-tamper watch policy
		if err := yaml.NewEncoder(os.Stdout).Encode(generateSelf(p)); err != nil {
			log.Fatal(err)
		}
	case verb == "genwin": // Windows/IIS Sysmon sensor config (the gen analog)
		fmt.Print(sysmonConfig(p))
	case verb == "sandbox":
		fmt.Print(sandbox(p))
	case verb == "check": // tetra tracingpolicy list | chaff check POLICY
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			log.Fatal(err)
		}
		if err := checkLoaded(p, string(b)); err != nil {
			log.Fatal(err)
		}
		fmt.Println("protected: policy active, mode", p.Mode)
	case verb == "canaries": // print this install's canaries to plant in the real datastore
		for _, c := range genCanaries(saltOf(p)) {
			fmt.Println(c)
		}
	case verb == "verify": // scan a dump/paste for this install's honeytokens (FILE or stdin)
		path := ""
		if len(os.Args) > 3 {
			path = os.Args[3]
		}
		verifyDump(p, path)
	case verb == "footprint": // print this install's resolved footprint, for the installer to source
		fp := footprintOf(p)
		fmt.Printf("CHAFF_POLICY_NAME=%s\nCHAFF_BINARY_NAME=%s\nCHAFF_INSTALL_DIR=%s\nCHAFF_LOG_DIR=%s\nCHAFF_GUARD_PORT=%d\nCHAFF_DIVERT_PORT=%d\nCHAFF_HONEYPOT_PORT=%d\n",
			fp.PolicyName, fp.BinaryName, fp.InstallDir, fp.LogDir, fp.GuardPort, fp.DivertPort, fp.HoneyPort)
		s := saltOf(p)
		for _, v := range longRunningVerbs {
			fmt.Printf("CHAFF_VERB_%s=%s\n", strings.ToUpper(v), verbOf(s, v))
		}
	case verb == "guard" && len(os.Args) == 5:
		serveGuard(p, os.Args[3], os.Args[4])
	case verb == "honeypot" && len(os.Args) >= 4:
		prof := ""
		if len(os.Args) > 4 {
			prof = os.Args[4]
		}
		serveHoneypot(p, os.Args[3], prof)
	case verb == "divert" && len(os.Args) == 7:
		serveDivert(p, os.Args[3], os.Args[4], os.Args[5], os.Args[6])
	case verb == "watch" && len(os.Args) == 5:
		watch(p, os.Args[3], os.Args[4])
	case verb == "watchwin" && len(os.Args) == 5: // Windows: Sysmon source + IIS log
		watchWin(p, os.Args[3], os.Args[4])
	default:
		log.Fatal("bad arguments")
	}
}
