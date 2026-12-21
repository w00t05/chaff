package main

import (
	"log"
	"os"
	"strings"
)

var stderr = os.Stderr

func fatal(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func splitLines(b []byte) []string {
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func readLines(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return splitLines(b)
}
