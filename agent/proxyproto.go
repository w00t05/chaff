package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// proxyListener wraps a net.Listener so each accepted connection transparently
// strips a HAProxy PROXY protocol header — v2 binary (what an AWS NLB with proxy
// protocol v2 sends) or v1 text (HAProxy) — and reports the real client as
// RemoteAddr. A connection with no PROXY header is served unchanged.
//
// The header is parsed in Accept under a short deadline because net/http reads
// the connection's RemoteAddr before the first Read; parsing lazily would hand
// the HTTP layer the proxy's address, not the client's. (Parsing in Accept
// serialises accepts; fine for the PoC, a production build would offload it.)
type proxyListener struct{ net.Listener }

func (l proxyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	pc := &proxyConn{Conn: c, r: bufio.NewReader(c)}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if addr, err := parseProxyHeader(pc.r); err == nil && addr != nil {
		pc.addr = addr
	}
	_ = c.SetReadDeadline(time.Time{})
	return pc, nil
}

type proxyConn struct {
	net.Conn
	r    *bufio.Reader
	addr net.Addr // the real client, when a PROXY header was present
}

func (c *proxyConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func (c *proxyConn) RemoteAddr() net.Addr {
	if c.addr != nil {
		return c.addr
	}
	return c.Conn.RemoteAddr()
}

var proxyV2Sig = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// parseProxyHeader consumes a PROXY header from br if one is present and returns
// the source address it names. If no header is present it consumes nothing
// (Peek does not advance the reader) and returns (nil, nil), so the bytes remain
// for the HTTP parser.
func parseProxyHeader(br *bufio.Reader) (net.Addr, error) {
	head, err := br.Peek(12)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(head, proxyV2Sig) {
		return parseProxyV2(br)
	}
	if h5, err := br.Peek(5); err == nil && string(h5) == "PROXY" {
		return parseProxyV1(br)
	}
	return nil, nil
}

func parseProxyV2(br *bufio.Reader) (net.Addr, error) {
	h, err := br.Peek(16)
	if err != nil {
		return nil, err
	}
	verCmd, fam := h[12], h[13]
	addrLen := int(binary.BigEndian.Uint16(h[14:16]))
	buf := make([]byte, 16+addrLen)
	if _, err := io.ReadFull(br, buf); err != nil { // consume header + address block
		return nil, err
	}
	if verCmd>>4 != 0x2 || verCmd&0x0F != 0x1 { // not version 2, or LOCAL command
		return nil, nil
	}
	a := buf[16:]
	switch fam {
	case 0x11: // TCP over IPv4
		if len(a) < 12 {
			return nil, nil
		}
		return &net.TCPAddr{IP: net.IPv4(a[0], a[1], a[2], a[3]), Port: int(binary.BigEndian.Uint16(a[8:10]))}, nil
	case 0x21: // TCP over IPv6
		if len(a) < 36 {
			return nil, nil
		}
		ip := make(net.IP, 16)
		copy(ip, a[0:16])
		return &net.TCPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(a[32:34]))}, nil
	}
	return nil, nil // UDP / UNSPEC: no usable source address
}

func parseProxyV1(br *bufio.Reader) (net.Addr, error) {
	line, err := br.ReadString('\n') // consumes through the CRLF
	if err != nil {
		return nil, err
	}
	f := strings.Fields(strings.TrimRight(line, "\r\n"))
	// PROXY TCP4 <src> <dst> <sport> <dport>
	if len(f) < 6 || f[1] == "UNKNOWN" {
		return nil, nil
	}
	ip := net.ParseIP(f[2])
	if ip == nil {
		return nil, nil
	}
	port, _ := strconv.Atoi(f[4])
	return &net.TCPAddr{IP: ip, Port: port}, nil
}
