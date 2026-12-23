package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"net"
	"net/http"
	"testing"
	"time"
)

func proxyV2TCP4(src string, sport int, dst string, dport int) []byte {
	var b bytes.Buffer
	b.Write(proxyV2Sig)
	b.WriteByte(0x21) // version 2, PROXY command
	b.WriteByte(0x11) // TCP over IPv4
	addr := make([]byte, 12)
	copy(addr[0:4], net.ParseIP(src).To4())
	copy(addr[4:8], net.ParseIP(dst).To4())
	binary.BigEndian.PutUint16(addr[8:10], uint16(sport))
	binary.BigEndian.PutUint16(addr[10:12], uint16(dport))
	binary.Write(&b, binary.BigEndian, uint16(len(addr)))
	b.Write(addr)
	return b.Bytes()
}

func TestParseProxyV2(t *testing.T) {
	payload := proxyV2TCP4("203.0.113.9", 51111, "10.0.0.5", 443)
	payload = append(payload, []byte("GET / HTTP/1.1\r\n\r\n")...)
	br := bufio.NewReader(bytes.NewReader(payload))
	addr, err := parseProxyHeader(br)
	if err != nil || addr == nil {
		t.Fatalf("parse: addr=%v err=%v", addr, err)
	}
	if ta, ok := addr.(*net.TCPAddr); !ok || ta.IP.String() != "203.0.113.9" || ta.Port != 51111 {
		t.Fatalf("got %v, want 203.0.113.9:51111", addr)
	}
	// The HTTP bytes after the header must remain for the next reader.
	rest, _ := br.ReadString('\n')
	if rest != "GET / HTTP/1.1\r\n" {
		t.Errorf("leftover = %q, want the HTTP request line", rest)
	}
}

func TestParseProxyV1(t *testing.T) {
	br := bufio.NewReader(bytes.NewReader([]byte("PROXY TCP4 198.51.100.7 10.0.0.5 4000 443\r\nGET /x HTTP/1.1\r\n")))
	addr, err := parseProxyHeader(br)
	if err != nil || addr == nil {
		t.Fatalf("parse v1: %v %v", addr, err)
	}
	if ta := addr.(*net.TCPAddr); ta.IP.String() != "198.51.100.7" || ta.Port != 4000 {
		t.Errorf("got %v, want 198.51.100.7:4000", addr)
	}
	if rest, _ := br.ReadString('\n'); rest != "GET /x HTTP/1.1\r\n" {
		t.Errorf("leftover = %q", rest)
	}
}

func TestParseProxyHeaderAbsentConsumesNothing(t *testing.T) {
	br := bufio.NewReader(bytes.NewReader([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")))
	addr, err := parseProxyHeader(br)
	if addr != nil || err != nil {
		t.Fatalf("no header expected, got addr=%v err=%v", addr, err)
	}
	if rest, _ := br.ReadString('\n'); rest != "GET / HTTP/1.1\r\n" {
		t.Errorf("a plain HTTP request must be left intact, got %q", rest)
	}
}

func req(remote string, hdr map[string]string) *http.Request {
	r, _ := http.NewRequest("GET", "/", nil)
	r.RemoteAddr = remote
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	return r
}

func TestResolveClientIPProxyProtocolAndCIDR(t *testing.T) {
	// proxy_protocol: the listener already put the real client in RemoteAddr.
	pp := resolveClientIP(req("203.0.113.9:51111", map[string]string{"X-Forwarded-For": "1.2.3.4"}),
		FrontendConfig{ProxyProtocol: true})
	if pp != "203.0.113.9" {
		t.Errorf("proxy_protocol should use the peer, got %s", pp)
	}
	// trusted_proxies: header honoured only from a trusted peer.
	fe := FrontendConfig{ClientIPHeader: "X-Forwarded-For", TrustedProxyHops: 1, TrustedProxies: []string{"10.0.0.0/8"}}
	if got := resolveClientIP(req("10.0.0.5:7000", map[string]string{"X-Forwarded-For": "203.0.113.9"}), fe); got != "203.0.113.9" {
		t.Errorf("trusted peer: want forwarded client, got %s", got)
	}
	if got := resolveClientIP(req("198.51.100.1:7000", map[string]string{"X-Forwarded-For": "203.0.113.9"}), fe); got != "198.51.100.1" {
		t.Errorf("untrusted peer must be ignored (anti-spoof), got %s", got)
	}
}

// End-to-end: a real serveFront listener with proxy_protocol strips a v2 header
// and the handler sees the client IP via clientIP(r).
func TestServeFrontProxyProtocolRoundTrip(t *testing.T) {
	setFrontend(Policy{Frontend: &FrontendConfig{ProxyProtocol: true}})
	defer setFrontend(Policy{})

	got := make(chan string, 1)
	srv := &http.Server{Addr: "127.0.0.1:0", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- clientIP(r)
		w.WriteHeader(200)
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	serveDone := make(chan struct{})
	go func() { srv.Serve(proxyListener{ln}); close(serveDone) }()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write(proxyV2TCP4("203.0.113.9", 51111, "10.0.0.5", 443))
	c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))

	select {
	case ip := <-got:
		if ip != "203.0.113.9" {
			t.Errorf("handler saw %s, want the PROXY-named client 203.0.113.9", ip)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("handler never ran")
	}

	// Stop the server and join its goroutine BEFORE the deferred setFrontend
	// reset runs, so that global write can't race the handler's clientIP read
	// (the data race the -race detector flags intermittently under load).
	srv.Close()
	<-serveDone
}
