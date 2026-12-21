//go:build windows

package main

import (
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// streamSysmonChannel consumes a Windows event channel in real time via an
// EvtSubscribe push subscription (sub-100ms latency, versus the ~200ms poll
// fallback), pushing each new event's rendered XML to out. It uses only the
// stdlib syscall package against wevtapi.dll — no third-party dependency.
//
// UNVALIDATED ON WINDOWS: this compiles for GOOS=windows but has not been run on
// a live Windows host (no Windows/IIS target in the lab — testing deferred). The
// event XML it yields is the same <Event>...</Event> shape watchwin's parser
// already handles on canned input. If the subscription cannot start, it falls
// back to polling wevtutil, which is the better-understood path.
func streamSysmonChannel(channel string, out chan<- []byte) {
	var (
		wevtapi          = syscall.NewLazyDLL("wevtapi.dll")
		evtSubscribe     = wevtapi.NewProc("EvtSubscribe")
		evtNext          = wevtapi.NewProc("EvtNext")
		evtRender        = wevtapi.NewProc("EvtRender")
		evtClose         = wevtapi.NewProc("EvtClose")
		kernel32         = syscall.NewLazyDLL("kernel32.dll")
		createEventW     = kernel32.NewProc("CreateEventW")
		waitForSingleObj = kernel32.NewProc("WaitForSingleObject")
	)
	const (
		subscribeToFutureEvents = 1
		renderEventXML          = 1
		waitMs                  = 1000
	)
	chanPtr, err := syscall.UTF16PtrFromString(channel)
	if err != nil {
		pollWevtutil(channel, out)
		return
	}
	queryPtr, _ := syscall.UTF16PtrFromString("*")
	signal, _, _ := createEventW.Call(0, 0, 0, 0) // auto-reset, non-signaled
	if signal == 0 {
		pollWevtutil(channel, out)
		return
	}
	sub, _, _ := evtSubscribe.Call(0, signal,
		uintptr(unsafe.Pointer(chanPtr)), uintptr(unsafe.Pointer(queryPtr)),
		0, 0, 0, subscribeToFutureEvents)
	if sub == 0 {
		pollWevtutil(channel, out) // subscription unavailable — degrade, don't go blind
		return
	}
	buf := make([]uint16, 64*1024)
	events := make([]uintptr, 16)
	for {
		waitForSingleObj.Call(signal, waitMs)
		for { // drain all events the signal covered
			var returned uint32
			r, _, _ := evtNext.Call(sub, uintptr(len(events)),
				uintptr(unsafe.Pointer(&events[0])), 0, 0,
				uintptr(unsafe.Pointer(&returned)))
			if r == 0 || returned == 0 {
				break
			}
			for i := 0; i < int(returned); i++ {
				var used, props uint32
				evtRender.Call(0, events[i], renderEventXML,
					uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])),
					uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
				if used > 0 {
					out <- []byte(syscall.UTF16ToString(buf[:used/2]))
				}
				evtClose.Call(events[i])
			}
		}
	}
}

// pollWevtutil is the fallback: query the channel through the built-in wevtutil
// on a tight interval (200ms, down from the original 1s) and push each event's
// XML. Correct and well-understood; used when the push subscription can't start.
func pollWevtutil(channel string, out chan<- []byte) {
	q := "/q:*[System[(EventID=1 or EventID=3 or EventID=5 or EventID=11)]]"
	seen := map[string]bool{}
	for {
		b, err := exec.Command("wevtutil", "qe", channel, q, "/f:xml", "/c:100").Output()
		if err == nil {
			for _, ev := range strings.SplitAfter(string(b), "</Event>") {
				ev = strings.TrimSpace(ev)
				if !strings.Contains(ev, "<Event") || seen[ev] {
					continue
				}
				seen[ev] = true
				out <- []byte(ev)
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
}
