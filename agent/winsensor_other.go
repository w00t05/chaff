//go:build !windows

package main

import "log"

// streamSysmonChannel is a no-op off Windows: a Windows event channel can only be
// consumed on Windows. A file source (used in dev/tests) goes through tailEvents
// instead, so the binary still builds and the parsers stay testable on Linux.
func streamSysmonChannel(channel string, _ chan<- []byte) {
	log.Printf("watchwin: event channel %q needs Windows; use a file source off-Windows", channel)
}
