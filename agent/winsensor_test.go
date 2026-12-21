package main

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestDefaultDirs(t *testing.T) {
	i, l := defaultDirs("linux", "aaa", "bbb")
	if i != "/usr/lib/aaa" || l != "/var/log/bbb" {
		t.Errorf("linux dirs = %s %s", i, l)
	}
	t.Setenv("ProgramFiles", `C:\Program Files`)
	t.Setenv("ProgramData", `C:\ProgramData`)
	i, l = defaultDirs("windows", "aaa", "bbb")
	if i != `C:\Program Files\aaa` || l != `C:\ProgramData\bbb\logs` {
		t.Errorf("windows dirs = %s %s", i, l)
	}
}

func TestSysmonConfigScopedToWorker(t *testing.T) {
	s := sysmonConfig(testPolicy())
	// Process start/stop logged broadly (watchwin walks the worker subtree in
	// code); network/file stay scoped to the worker image.
	for _, frag := range []string{"<Sysmon", "</Sysmon>",
		`<ProcessCreate onmatch="exclude">`, `<ProcessTerminate onmatch="exclude">`,
		"NetworkConnect", "FileCreate", `\w3wp.exe`} {
		if !strings.Contains(s, frag) {
			t.Errorf("sysmon config missing %q:\n%s", frag, s)
		}
	}
	// ProcessCreate must NOT pin ParentImage anymore — the taint walk, not the
	// Sysmon filter, decides what is in the worker subtree.
	if strings.Contains(s, "ParentImage") {
		t.Errorf("sysmon config should not scope ProcessCreate by ParentImage:\n%s", s)
	}
}

func TestIsAbsBinaryPath(t *testing.T) {
	for _, c := range []struct {
		p  string
		ok bool
	}{
		{"/opt/chaff/chaff", true}, {`C:\chaff\chaff.exe`, true}, {"C:/chaff/chaff", true},
		{"chaff.exe", false}, {"", false}, {"C:chaff", false}, {`\chaff`, false},
	} {
		if isAbsBinaryPath(c.p) != c.ok {
			t.Errorf("isAbsBinaryPath(%q)=%v, want %v", c.p, isAbsBinaryPath(c.p), c.ok)
		}
	}
}

func TestLooksLikeFilePath(t *testing.T) {
	for _, c := range []struct {
		s    string
		file bool
	}{
		{"Microsoft-Windows-Sysmon/Operational", false}, // channel, NOT a file
		{`C:\chaff\events.xml`, true}, {"/var/log/events", true},
		{"events.xml", true}, {`\\host\share\e`, true},
	} {
		if looksLikeFilePath(c.s) != c.file {
			t.Errorf("looksLikeFilePath(%q)=%v, want %v", c.s, looksLikeFilePath(c.s), c.file)
		}
	}
}

func TestWinClassifierAncestryWalk(t *testing.T) {
	p := testPolicy()
	c := newWinClassifier(p)
	// w3wp -> conhost (allowlisted): not flagged, but conhost is now tainted.
	if inc := c.classify(sysmonEventXML(1, map[string]string{
		"ParentImage": `C:\Windows\System32\inetsrv\w3wp.exe`, "ParentProcessId": "100",
		"Image": `C:\Windows\System32\conhost.exe`, "ProcessId": "200",
	})); inc != nil {
		t.Fatalf("w3wp->conhost (allowlisted) should be benign, got %+v", inc)
	}
	// conhost(200) -> cmd(300): caught via taint, though conhost is not a worker/toolchain parent.
	inc := c.classify(sysmonEventXML(1, map[string]string{
		"ParentImage": `C:\Windows\System32\conhost.exe`, "ParentProcessId": "200",
		"Image": `C:\Windows\System32\cmd.exe`, "ProcessId": "300",
	}))
	if inc == nil || inc.Kind != "unexpected_exec" || inc.PID != 300 {
		t.Fatalf("laundered conhost->cmd should be unexpected_exec pid=300, got %+v", inc)
	}
	// Terminate conhost(200): its taint is pruned, so a later child of 200 is not flagged.
	c.classify(sysmonEventXML(5, map[string]string{"ProcessId": "200"}))
	if inc := c.classify(sysmonEventXML(1, map[string]string{
		"ParentImage": `C:\Windows\System32\conhost.exe`, "ParentProcessId": "200",
		"Image": `C:\Windows\System32\cmd.exe`, "ProcessId": "400",
	})); inc != nil {
		t.Fatalf("after terminate(200), child of 200 should be untainted, got %+v", inc)
	}
}

func sysmonEventXML(id int, data map[string]string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, `<Event><System><EventID>%d</EventID><TimeCreated SystemTime="2026-12-20T01:02:03.1234567Z"/></System><EventData>`, id)
	for k, v := range data {
		fmt.Fprintf(&b, `<Data Name="%s">%s</Data>`, k, v)
	}
	b.WriteString(`</EventData></Event>`)
	return []byte(b.String())
}

func TestParseSysmonProcessCreate(t *testing.T) {
	p := testPolicy()
	// worker -> powershell: flagged.
	inc := parseSysmon(sysmonEventXML(1, map[string]string{
		"ParentImage": `C:\Windows\System32\inetsrv\w3wp.exe`,
		"Image":       `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		"CommandLine": "powershell -enc ZQ==",
	}), p)
	if inc == nil || inc.Kind != "unexpected_exec" || inc.Blocked {
		t.Fatalf("worker->powershell should be unexpected_exec (detect-only), got %+v", inc)
	}
	if !strings.Contains(inc.Detail, "LOLBin") {
		t.Errorf("LOLBin detail missing: %s", inc.Detail)
	}
	// worker -> csc.exe (compiling a page): NOT flagged.
	if inc := parseSysmon(sysmonEventXML(1, map[string]string{
		"ParentImage": `C:\Windows\System32\inetsrv\w3wp.exe`,
		"Image":       `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`,
	}), p); inc != nil {
		t.Errorf("worker->csc.exe must not flag (ASP.NET codegen), got %+v", inc)
	}
	// SECOND HOP: csc.exe -> cmd.exe is the real tell.
	if inc := parseSysmon(sysmonEventXML(1, map[string]string{
		"ParentImage": `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`,
		"Image":       `C:\Windows\System32\cmd.exe`,
	}), p); inc == nil || inc.Kind != "unexpected_exec" {
		t.Errorf("csc.exe->cmd.exe (second hop) must flag, got %+v", inc)
	}
	// unrelated parent: ignored.
	if inc := parseSysmon(sysmonEventXML(1, map[string]string{
		"ParentImage": `C:\Windows\explorer.exe`, "Image": `C:\Windows\System32\cmd.exe`,
	}), p); inc != nil {
		t.Errorf("non-worker parent must be ignored, got %+v", inc)
	}
}

func TestParseSysmonSetsChildPID(t *testing.T) {
	inc := parseSysmon(sysmonEventXML(1, map[string]string{
		"ParentImage": `C:\...\w3wp.exe`, "Image": `C:\Windows\System32\cmd.exe`, "ProcessId": "4321",
	}), testPolicy())
	if inc == nil || inc.PID != 4321 {
		t.Fatalf("exec incident must carry the child PID, got %+v", inc)
	}
}

func TestEnforceablePredicate(t *testing.T) {
	mon := testPolicy() // mode: monitor
	enf := testPolicy()
	enf.Mode = "enforce"
	exec := &Incident{Kind: "unexpected_exec", PID: 10}
	conn := &Incident{Kind: "unexpected_connection", PID: 10} // PID is the worker: unsafe
	write := &Incident{Kind: "unexpected_write", PID: 10}
	noPID := &Incident{Kind: "unexpected_exec"}
	cases := []struct {
		name string
		inc  *Incident
		p    Policy
		want bool
	}{
		{"monitor never acts", exec, mon, false},
		{"enforce + worker child exec", exec, enf, true},
		{"enforce + connection (needs driver)", conn, enf, false},
		{"enforce + file write (needs driver)", write, enf, false},
		{"enforce + exec but no PID", noPID, enf, false},
	}
	for _, c := range cases {
		if got := enforceable(c.inc, c.p); got != c.want {
			t.Errorf("%s: enforceable = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestKillPIDTerminates(t *testing.T) {
	// A real process that would otherwise outlive the test; killPID must end it.
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start a test process: %v", err)
	}
	if err := killPID(cmd.Process.Pid); err != nil {
		t.Fatalf("killPID: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done: // terminated
	case <-time.After(5 * time.Second):
		t.Fatal("process survived killPID")
	}
}

func TestParseSysmonNetworkAndFile(t *testing.T) {
	p := testPolicy()
	p.AllowConnect = []string{"127.0.0.0/8"}
	p.AllowWrite = []string{`C:/inetpub/wwwroot/uploads/`}
	// worker outbound to the internet: flagged.
	if inc := parseSysmon(sysmonEventXML(3, map[string]string{
		"Image": `C:\Windows\System32\inetsrv\w3wp.exe`, "DestinationIp": "203.0.113.9", "DestinationPort": "443",
	}), p); inc == nil || inc.Kind != "unexpected_connection" {
		t.Errorf("worker outbound should flag, got %+v", inc)
	}
	// worker to allowed loopback CIDR: ignored.
	if inc := parseSysmon(sysmonEventXML(3, map[string]string{
		"Image": `C:\Windows\System32\inetsrv\w3wp.exe`, "DestinationIp": "127.0.0.1", "DestinationPort": "3000",
	}), p); inc != nil {
		t.Errorf("worker->loopback must be ignored, got %+v", inc)
	}
	// worker writing a webshell outside allow_write: flagged.
	if inc := parseSysmon(sysmonEventXML(11, map[string]string{
		"Image": `C:\Windows\System32\inetsrv\w3wp.exe`, "TargetFilename": `C:\inetpub\wwwroot\shell.aspx`,
	}), p); inc == nil || inc.Kind != "unexpected_write" {
		t.Errorf("worker write outside allow_write should flag, got %+v", inc)
	}
	// worker writing into an allowed dir: ignored.
	if inc := parseSysmon(sysmonEventXML(11, map[string]string{
		"Image": `C:\Windows\System32\inetsrv\w3wp.exe`, "TargetFilename": `C:\inetpub\wwwroot\uploads\a.jpg`,
	}), p); inc != nil {
		t.Errorf("worker write into allow_write must be ignored, got %+v", inc)
	}
}

func TestW3CParseAndCorrelate(t *testing.T) {
	var w w3cParser
	// The #Fields directive sets the column order.
	if _, ok := w.parse("#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status time-taken"); ok {
		t.Error("the #Fields directive is not a request")
	}
	r, ok := w.parse("2026-12-20 01:02:03 203.0.113.9 GET /account id=7 200 42")
	if !ok || r.IP != "203.0.113.9" || r.URI != "/account?id=7" || r.Method != "GET" || r.Status != 200 {
		t.Fatalf("W3C parse wrong: %+v ok=%v", r, ok)
	}
	if r.Dur < 0.041 || r.Dur > 0.043 { // 42ms
		t.Errorf("time-taken should be 0.042s, got %v", r.Dur)
	}
	// A kernel event at the same second must correlate to that request (source-IP
	// recovery), exactly like the Linux path.
	inc := parseSysmon(sysmonEventXML(1, map[string]string{
		"ParentImage": `C:\...\w3wp.exe`, "Image": `C:\Windows\System32\cmd.exe`,
	}), testPolicy())
	got := duringWithin([]Request{r}, inc.Time, 1.0) // W3C whole-second tolerance
	if len(got) != 1 || got[0].IP != "203.0.113.9" {
		t.Errorf("correlation failed to recover the client IP: %+v", got)
	}
}
