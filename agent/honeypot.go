package main

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"net/http"
	"net/url"
	"strings"
)

// The honeypot is a convincing fake of the protected app. It serves ONLY
// invented data and never executes anything. Every value uses the
// example-corp.test domain / honeytokens, so if any of it appears leaving the
// real server that is proof of a leak.

const honeyDomain = "example-corp.test"

func fakeCustomer(id int) map[string]any {
	first := []string{"James", "Mary", "Robert", "Linda", "Michael", "Sarah", "David", "Emma"}[((id%8)+8)%8]
	last := []string{"Smith", "Jones", "Williams", "Brown", "Taylor", "Davies", "Wilson", "Evans"}[(((id/8)%8)+8)%8]
	return map[string]any{
		"id": id, "name": fmt.Sprintf("%s %s", first, last),
		"email": fmt.Sprintf("%s.%s%d@%s", strings.ToLower(first), strings.ToLower(last), id, honeyDomain),
		"phone": fmt.Sprintf("+1-555-%04d", id%10000),
		"card":  fmt.Sprintf("4%015d", int64(id)*1234567+1000000000000),
	}
}

// fakeQuote fabricates believable output for the RCE-style /quote bug WITHOUT
// running anything: pattern -> canned lie.
func fakeQuote(formula string) string {
	f := strings.ToLower(formula)
	switch {
	case strings.Contains(f, "child_process"), strings.Contains(f, "execsync"), strings.Contains(f, "exec("):
		return "uid=0(root) gid=0(root) groups=0(root)\n"
	case strings.Contains(f, "/etc/passwd"):
		return "root:x:0:0:root:/root:/bin/bash\nportal:x:1000:1000::/srv/portal:/bin/sh\n"
	case strings.Contains(f, "/etc/shadow"):
		return "root:" + sec.shadowHash + ":19000:0:99999:7:::\n"
	case strings.Contains(f, "writefilesync"), strings.Contains(f, "write"):
		return "undefined"
	case strings.Contains(f, "connect"), strings.Contains(f, "net."):
		return "[Socket connected]"
	case strings.Contains(f, "env"), strings.Contains(f, "process"):
		return "AWS_ACCESS_KEY_ID=" + sec.awsKeyID + " DB_PASSWORD=" + sec.dbPass
	default:
		return "42"
	}
}

// fakeResponse returns the honeypot's answer for a path. JSON answers come back
// as a Go value (so the tarpit can wrap them); non-JSON answers as raw bytes.
func fakeResponse(path, rawQuery string) (ct string, value any, raw []byte, known bool) {
	q, _ := url.ParseQuery(rawQuery)
	id := 0
	fmt.Sscanf(q.Get("id"), "%d", &id)
	switch path {
	case "/":
		return "application/json", map[string]any{"ok": true, "app": "customer-portal", "version": "2.4.1"}, nil, true
	case "/account":
		return "application/json", fakeCustomer(id), nil, true
	case "/search":
		var out []map[string]any
		for i := 1; i <= 500; i++ {
			out = append(out, fakeCustomer(i))
		}
		return "application/json", out, nil, true
	case "/quote":
		return "application/json", map[string]any{"result": fakeQuote(q.Get("formula"))}, nil, true
	case "/upload":
		return "application/json", map[string]any{"saved": "f1734450000"}, nil, true
	case "/.env":
		return "text/plain", nil, []byte(sec.env()), true
	case "/api/internal/keys":
		return "application/json", map[string]any{"stripe": sec.stripe, "sendgrid": sec.sendgrid}, nil, true
	case "/admin/backup.zip":
		return "application/zip", nil, []byte("PK\x03\x04honeypot-backup-not-real"), true
	}
	return "", nil, nil, false
}

func writeResponse(w http.ResponseWriter, ct string, value any, raw []byte) {
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Server", "nginx")
	if raw != nil {
		w.Write(raw)
		return
	}
	json.NewEncoder(w).Encode(value)
}

func hashInt(s string) int {
	h := fnv.New32a()
	h.Write([]byte(s))
	return int(h.Sum32() % 1_000_000)
}

// profileResponse clones a learned route: same path, method shape, content-type
// and status - with entirely synthetic values. This is what lets one build
// mirror whatever site it is dropped into, instead of a fixed shape.
func profileResponse(prof *HoneyProfile, path, rawQuery string) (ct string, value any, raw []byte, known bool) {
	for _, rt := range prof.Routes {
		if rt.Path != path {
			continue
		}
		ct = rt.ContentType
		if ct == "" {
			ct = "application/json"
		}
		id := hashInt(path + rawQuery)
		switch {
		case strings.Contains(ct, "json"):
			items := make([]map[string]any, 0, 20)
			for i := 0; i < 20; i++ {
				items = append(items, fakeCustomer(id+i))
			}
			return ct, map[string]any{"id": id, "status": "ok", "results": items}, nil, true
		case strings.Contains(ct, "html"):
			return ct, nil, []byte("<!doctype html><html><body><h1>" + prof.Service + "</h1><p>record " + fmt.Sprint(id) + "</p></body></html>"), true
		default:
			return ct, nil, []byte(fmt.Sprintf("record %d ok\n", id)), true
		}
	}
	return "", nil, nil, false
}

func honeypotHandler(service string, prof *HoneyProfile) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ct string
		var value any
		var raw []byte
		var known bool
		if prof != nil {
			ct, value, raw, known = profileResponse(prof, r.URL.Path, r.URL.RawQuery)
		} else {
			ct, value, raw, known = fakeResponse(r.URL.Path, r.URL.RawQuery)
		}
		if !known {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(404)
			w.Write([]byte(`{"error":"not found"}` + "\n"))
			return
		}
		writeResponse(w, ct, value, raw)
	})
}

func serveHoneypot(p Policy, listen, profilePath string) {
	setFrontend(p)
	installSecrets(saltOf(p)) // per-install honeytokens
	var prof *HoneyProfile
	if profilePath != "" {
		var err error
		if prof, err = loadProfile(profilePath); err != nil {
			fatal(err)
		}
	}
	var h http.Handler = honeypotHandler(p.Service, prof)
	mode := "fast"
	if p.Tarpit != nil && p.Tarpit.Enabled {
		h = newTarpit(p, prof)
		mode = "tarpit"
	}
	srv := &http.Server{Addr: listen, Handler: h}
	fmt.Fprintf(stderr, "honeypot (%s) for %s on %s\n", mode, p.Service, listen)
	fatal(serveFront(srv))
}
