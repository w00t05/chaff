package main

import (
	"bufio"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Windows/IIS reflex sensor — the Windows analog of the Linux Tetragon reflex.
//
// It mirrors the Linux split exactly: `genwin` emits a Sysmon config (the
// declarative policy for an external, Microsoft-signed kernel sensor, just as
// `gen` emits a Tetragon policy), and `watchwin` tails Sysmon's event channel +
// the IIS W3C access log and emits the SAME Incident kinds the Linux `watch`
// produces. Everything downstream (defend, divert, report) consumes that
// Incident stream unchanged — no new decision logic, no model. See
// docs/windows-reflex.md. v1 is detect-only (no kill-parity; that is the v2
// minifilter/WFP driver), which degrades exactly like a Linux host without
// Tetragon: the data plane still defends, reflexes are off.

// Protected workers: the IIS app-pool worker and the out-of-process ASP.NET Core
// host. "unexpected" means "a child of these not on the legit-child allowlist".
var winWorkers = []string{"w3wp.exe", "dotnet.exe"}

// winAllowedChildren: processes a healthy worker legitimately spawns. The
// ASP.NET runtime-codegen toolchain is here NOT because it is safe but so the
// sensor flags the SECOND hop (csc.exe -> cmd.exe) that is the real tell, rather
// than the worker compiling a page. (See the NemesIIS note in the design doc.)
var winAllowedChildren = []string{
	"csc.exe", "vbc.exe", "cvtres.exe", "conhost.exe", "w3wp.exe",
	"dotnet.exe", "werfault.exe", "csc.dll",
}

// winLOLBins: the shells/living-off-the-land binaries a worker (or the codegen
// toolchain) spawning is the classic post-exploitation signal. Used only to
// enrich the incident detail; the trigger itself is allowlist-negative.
var winLOLBins = []string{
	"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
	"mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
	"curl.exe", "net.exe", "net1.exe", "whoami.exe", "nltest.exe", "bash.exe",
}

func baseLower(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	return strings.ToLower(filepath.Base(p))
}

func inSetBase(path string, set []string) bool {
	b := baseLower(path)
	for _, s := range set {
		if b == s {
			return true
		}
	}
	return false
}

// sysmonConfig renders a Sysmon configuration scoped to the protected IIS
// worker(s). Deterministic string templating — the Windows equivalent of
// generate()/generateDenied(). It logs process starts under the worker, outbound
// connections from the worker, and file writes by the worker; watchwin applies
// the allowlist/anomaly logic in code so classification is not Sysmon's job.
func sysmonConfig(p Policy) string {
	var b strings.Builder
	b.WriteString("<Sysmon schemaversion=\"4.90\">\n  <EventFiltering>\n")
	// Process start/stop captured broadly (onmatch=exclude with no rules = log
	// all): watchwin walks the worker's process subtree in code (taint), so a
	// child laundered through intermediate processes (w3wp -> a -> b -> cmd) is
	// still caught, not just the immediate child. ProcessTerminate prunes the
	// taint set (and defeats PID reuse). Web hosts spawn few processes, so the
	// volume stays low.
	b.WriteString("    <RuleGroup groupRelation=\"or\">\n      <ProcessCreate onmatch=\"exclude\"></ProcessCreate>\n    </RuleGroup>\n")
	b.WriteString("    <RuleGroup groupRelation=\"or\">\n      <ProcessTerminate onmatch=\"exclude\"></ProcessTerminate>\n    </RuleGroup>\n")
	// NetworkConnect: outbound from the worker.
	b.WriteString("    <RuleGroup groupRelation=\"or\">\n      <NetworkConnect onmatch=\"include\">\n")
	for _, w := range winWorkers {
		fmt.Fprintf(&b, "        <Image condition=\"end with\">\\%s</Image>\n", w)
	}
	b.WriteString("      </NetworkConnect>\n    </RuleGroup>\n")
	// FileCreate: writes by the worker.
	b.WriteString("    <RuleGroup groupRelation=\"or\">\n      <FileCreate onmatch=\"include\">\n")
	for _, w := range winWorkers {
		fmt.Fprintf(&b, "        <Image condition=\"end with\">\\%s</Image>\n", w)
	}
	b.WriteString("      </FileCreate>\n    </RuleGroup>\n")
	b.WriteString("  </EventFiltering>\n</Sysmon>\n")
	return b.String()
}

// sysmonEvent is the subset of a Sysmon event (as `wevtutil ... /f:xml` renders
// it) that the mapper needs.
type sysmonEvent struct {
	System struct {
		EventID     int `xml:"EventID"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

func (e sysmonEvent) field(name string) string {
	for _, d := range e.EventData.Data {
		if d.Name == name {
			return d.Value
		}
	}
	return ""
}

func sysmonTime(s string) time.Time {
	for _, layout := range []string{"2006-01-02T15:04:05.000000000Z07:00", "2006-01-02T15:04:05.0000000Z", time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Now()
}

// winToolchainParents seed the worker subtree even on a warm start (an event
// whose ancestor spawn we missed), so csc.exe->cmd.exe is caught without having
// seen w3wp->csc.exe. Normally the taint set already covers them.
var winToolchainParents = []string{"csc.exe", "vbc.exe"}

// winClassifier maps Sysmon events to Incidents while tracking the protected
// worker's process subtree. A process is "tainted" if its parent is a worker,
// an ASP.NET toolchain binary, or already tainted; taint propagates to its
// children and is pruned on ProcessTerminate. This walks the full ancestry, so
// a child laundered through intermediate processes (w3wp -> conhost -> cmd) is
// caught, not just the immediate child — the user-mode stand-in for the kernel
// driver's ancestry-aware deny.
type winClassifier struct {
	p       Policy
	tainted map[int]bool
}

func newWinClassifier(p Policy) *winClassifier {
	return &winClassifier{p: p, tainted: map[int]bool{}}
}

// classify is deterministic and lives here (defence in depth): even if the
// Sysmon config over-captures, CHAFF decides what counts. The source IP is not
// in a server-side process event — watchwin recovers it by correlating with the
// IIS access log, the same way Linux watch() correlates with nginx.
func (c *winClassifier) classify(line []byte) *Incident {
	var e sysmonEvent
	if xml.Unmarshal(line, &e) != nil {
		return nil
	}
	t := sysmonTime(e.System.TimeCreated.SystemTime)
	p := c.p
	switch e.System.EventID {
	case 1: // ProcessCreate
		parent, image, cmd := e.field("ParentImage"), e.field("Image"), e.field("CommandLine")
		ppid, _ := strconv.Atoi(strings.TrimSpace(e.field("ParentProcessId")))
		pid, _ := strconv.Atoi(strings.TrimSpace(e.field("ProcessId")))
		inSubtree := inSetBase(parent, winWorkers) || inSetBase(parent, winToolchainParents) || c.tainted[ppid]
		if !inSubtree {
			return nil
		}
		c.tainted[pid] = true // in the worker subtree; so are its children
		if inSetBase(image, winAllowedChildren) {
			return nil // benign (worker compiling a page); stays tainted so ITS shell child is caught
		}
		detail := "worker-subtree child " + baseLower(image) + " (parent " + baseLower(parent) + ")"
		if inSetBase(image, winLOLBins) {
			detail = "worker-subtree LOLBin/shell " + baseLower(image) + " (parent " + baseLower(parent) + ")"
		}
		if cmd != "" {
			detail += ": " + cmd
		}
		return &Incident{Time: t, Service: p.Service, Kind: "unexpected_exec", Blocked: false, Detail: detail, PID: pid} // pid = the child, safe to terminate
	case 5: // ProcessTerminate — prune taint (bounds the map; defeats PID reuse)
		if pid, err := strconv.Atoi(strings.TrimSpace(e.field("ProcessId"))); err == nil {
			delete(c.tainted, pid)
		}
		return nil
	case 3: // NetworkConnect
		image := e.field("Image")
		if !inSetBase(image, winWorkers) {
			return nil
		}
		dst, dport := e.field("DestinationIp"), e.field("DestinationPort")
		if dst == "" || ipInCIDRs(dst, p.AllowConnect) || dst == "127.0.0.1" || dst == "::1" {
			return nil
		}
		return &Incident{Time: t, Service: p.Service, Kind: "unexpected_connection", Blocked: false,
			Detail: "worker " + baseLower(image) + " -> " + dst + ":" + dport}
	case 11: // FileCreate
		image, target := e.field("Image"), e.field("TargetFilename")
		if !inSetBase(image, winWorkers) || target == "" {
			return nil
		}
		norm := strings.ReplaceAll(target, "\\", "/")
		for _, w := range p.AllowWrite {
			if strings.HasPrefix(norm, strings.ReplaceAll(w, "\\", "/")) {
				return nil
			}
		}
		return &Incident{Time: t, Service: p.Service, Kind: "unexpected_write", Blocked: false,
			Detail: "worker " + baseLower(image) + " wrote " + target}
	}
	return nil
}

// parseSysmon classifies a single event with no history (immediate-parent view),
// for callers that do not maintain a process subtree. watchwin uses a persistent
// winClassifier so it gets the full ancestry walk.
func parseSysmon(line []byte, p Policy) *Incident { return newWinClassifier(p).classify(line) }

// w3cParser parses IIS W3C extended logs. The field order is declared by a
// "#Fields:" directive that can change mid-file, so the parser is stateful.
type w3cParser struct{ fields []string }

func (w *w3cParser) parse(line string) (Request, bool) {
	line = strings.TrimRight(line, "\r\n")
	if strings.HasPrefix(line, "#Fields:") {
		w.fields = strings.Fields(strings.TrimPrefix(line, "#Fields:"))
		return Request{}, false
	}
	if line == "" || strings.HasPrefix(line, "#") || len(w.fields) == 0 {
		return Request{}, false
	}
	cols := strings.Fields(line)
	if len(cols) != len(w.fields) {
		return Request{}, false
	}
	m := map[string]string{}
	for i, f := range w.fields {
		m[f] = cols[i]
	}
	var r Request
	r.IP = m["c-ip"]
	r.Method = m["cs-method"]
	r.URI = m["cs-uri-stem"]
	if q := m["cs-uri-query"]; q != "" && q != "-" {
		r.URI += "?" + q
	}
	r.Status, _ = strconv.Atoi(m["sc-status"])
	if tt, err := strconv.Atoi(m["time-taken"]); err == nil { // IIS time-taken is ms
		r.Dur = float64(tt) / 1000
	}
	// W3C date+time are UTC.
	if ts, err := time.Parse("2006-01-02 15:04:05", m["date"]+" "+m["time"]); err == nil {
		r.Time = float64(ts.Unix())
	}
	return r, r.IP != ""
}

// tailEvents tails a file of XML events delimited by a closing tag (Sysmon
// events span multiple lines, unlike the Linux JSON-lines kernel log).
func tailEvents(path, closeTag string, out chan<- []byte) {
	var f *os.File
	for first := true; ; first = false {
		var err error
		if f, err = os.Open(path); err == nil {
			if first {
				f.Seek(0, io.SeekEnd)
			}
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	r := bufio.NewReader(f)
	var buf []byte
	for {
		b, err := r.ReadBytes('\n')
		buf = append(buf, b...)
		if idx := strings.Index(string(buf), closeTag); idx >= 0 {
			end := idx + len(closeTag)
			out <- append([]byte(nil), buf[:end]...)
			buf = append([]byte(nil), buf[end:]...)
		}
		if err == io.EOF {
			time.Sleep(50 * time.Millisecond)
		} else if err != nil {
			return
		}
	}
}

// looksLikeFilePath reports whether a watchwin source is a filesystem path (to
// tail) rather than a Windows event-channel name (to subscribe to). A channel
// name like "Microsoft-Windows-Sysmon/Operational" contains '/' but is not a
// path: it has no backslash, no drive letter, no leading '/', and no .xml suffix.
func looksLikeFilePath(src string) bool {
	s := strings.ToLower(src)
	switch {
	case strings.Contains(src, "\\"): // C:\... or \\unc
		return true
	case strings.HasPrefix(src, "/"): // unix absolute (dev/test on Linux)
		return true
	case strings.HasSuffix(s, ".xml"):
		return true
	case len(src) >= 2 && src[1] == ':': // C:
		return true
	}
	return false
}

// enforceable reports whether CHAFF can block this incident from user mode. Only
// a worker CHILD process is safe to terminate (it is the attacker's, not the
// app); a connection or file write is done BY the worker itself, so blocking
// those without killing the app needs the kernel driver (see docs/windows-reflex.md).
// This is the honest line between v1 user-mode enforce and the v2 driver.
func enforceable(inc *Incident, p Policy) bool {
	return p.Mode == "enforce" && inc.Kind == "unexpected_exec" && inc.PID > 0
}

// killPID terminates a process by id. os.Process.Kill maps to TerminateProcess
// on Windows and SIGKILL on Unix, so this is pure, cross-platform Go — no driver.
// It is a post-start terminate, not a pre-execution deny: the child already ran,
// so a fast payload can win the race. Closing that gap is the v2 kernel callback.
func killPID(pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Kill()
}

// watchWin is the Windows `watch`: it tails the Sysmon event source + the IIS
// W3C log, correlates kernel events to requests for the source IP, and emits
// Incident JSON — identical output contract to watch().
func watchWin(p Policy, sysmonSrc, iisLog string) {
	kc, ac := make(chan []byte, 256), make(chan []byte, 256)
	// A filesystem path is tailed as a file of events; otherwise it is a Windows
	// event-channel name, consumed by a real-time push subscription (see
	// streamSysmonChannel, build-tagged per OS). The channel name itself contains
	// '/' (e.g. Microsoft-Windows-Sysmon/Operational), so the test is "does it look
	// like a file path", not "does it contain a slash".
	if looksLikeFilePath(sysmonSrc) {
		go tailEvents(sysmonSrc, "</Event>", kc)
	} else {
		go streamSysmonChannel(sysmonSrc, kc)
	}
	if iisLog != "" {
		go tail(iisLog, ac)
	}
	cls := newWinClassifier(p) // persistent: tracks the worker's process subtree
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
	var w w3cParser
	enc := jsonEncoder()
	tick := time.NewTicker(100 * time.Millisecond)
	for {
		select {
		case l := <-kc:
			if i := cls.classify(l); i != nil {
				// Enforce mode acts NOW, before the 2s correlation wait — the
				// whole point is to cut the attacker's shell fast. Only a worker
				// child is terminated (safe); conn/write by the worker needs the
				// driver and stays report-only.
				if enforceable(i, p) {
					if err := killPID(i.PID); err == nil {
						i.Blocked = true
						i.Detail += " [terminated]"
					} else {
						i.Detail += " [terminate failed: " + err.Error() + "]"
					}
				}
				pending = append(pending, held{i, time.Now().Add(2 * time.Second)})
			}
		case l := <-ac:
			r, ok := w.parse(string(l))
			if !ok {
				continue
			}
			if reqs = append(reqs, r); len(reqs) > 10000 {
				reqs = append([]Request(nil), reqs[5000:]...)
			}
			if decoy[strings.SplitN(r.URI, "?", 2)[0]] {
				enc(Incident{Time: time.Unix(int64(r.Time), 0), Service: p.Service,
					Kind: "decoy_touched", Detail: r.URI, Requests: []Request{r}})
			}
		case now := <-tick.C:
			var keep []held
			for _, h := range pending {
				if now.Before(h.due) {
					keep = append(keep, h)
					continue
				}
				h.inc.Requests = duringWithin(reqs, h.inc.Time, 1.0) // W3C is whole-second
				enc(*h.inc)
			}
			pending = keep
		}
	}
}
