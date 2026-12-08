// Command shelltest is a tiny operator client for e2e-shell.sh: it opens a shell
// task server-side, dials the viewer socket, sends a command, and prints the
// terminal output it receives. Build-time only; not shipped.
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	base := os.Args[1]   // http://127.0.0.1:PORT
	agent := os.Args[2]  // agent id
	cmd := os.Args[3]    // command to type, e.g. "echo hi"
	// 1. start session
	body := strings.NewReader(`{"agent_id":"` + agent + `"}`)
	resp, err := http.Post(base+"/admin/api/v1/shell/start", "application/json", body)
	if err != nil { fail("start: %v", err) }
	var jr struct{ Session string `json:"session"` }
	json.NewDecoder(resp.Body).Decode(&jr)
	resp.Body.Close()
	if jr.Session == "" { fail("no session") }

	// 1b. wait for the agent to attach (state=live), else the first bytes are lost
	for i := 0; i < 100; i++ {
		r2, err := http.Get(base + "/admin/api/v1/shell")
		if err == nil {
			var list struct {
				Sessions []struct{ Session, State string } `json:"sessions"`
			}
			json.NewDecoder(r2.Body).Decode(&list)
			r2.Body.Close()
			for _, s := range list.Sessions {
				if s.Session == jr.Session && s.State == "live" { i = 1000; break }
			}
		}
		if i >= 1000 { break }
		time.Sleep(100 * time.Millisecond)
	}

	// 2. dial viewer
	c, br, err := dialWS("ws"+strings.TrimPrefix(base, "http") + "/admin/api/v1/shell/" + jr.Session + "/view")
	if err != nil { fail("dial: %v", err) }

	// 3. send command bytes
	if err := writeFrame(c, 0x2, envelope(map[string]any{"type": "data"}, []byte(cmd+"\n"))); err != nil {
		fail("send: %v", err)
	}

	// 4. read output for a few seconds
	deadline := time.Now().Add(6 * time.Second)
	var out []byte
	for time.Now().Before(deadline) {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		payload, err := readPayload(br, 2*time.Second)
		if err != nil { break }
		out = append(out, payload...)
		if strings.Contains(string(out), "SHELL-OK-MARKER") { break }
	}
	fmt.Print(string(out))
}

func envelope(h any, payload []byte) []byte {
	b, _ := json.Marshal(h)
	buf := make([]byte, 4, 4+len(b)+len(payload))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(b)))
	buf = append(buf, b...)
	return append(buf, payload...)
}

func dialWS(raw string) (net.Conn, *bufio.Reader, error) {
	raw = strings.TrimPrefix(raw, "ws://")
	i := strings.IndexByte(raw, '/')
	host, path := raw[:i], raw[i:]
	c, err := net.DialTimeout("tcp", host, 3*time.Second)
	if err != nil { return nil, nil, err }
	kb := make([]byte, 16); rand.Read(kb)
	key := base64.StdEncoding.EncodeToString(kb)
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", path, host, key)
	br := bufio.NewReader(c)
	r, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil { return nil, nil, err }
	if r.StatusCode != 101 { return nil, nil, fmt.Errorf("status %d", r.StatusCode) }
	return c, br, nil
}

func writeFrame(c net.Conn, op byte, payload []byte) error {
	hdr := []byte{0x80 | op}
	n := len(payload)
	switch {
	case n <= 125:
		hdr = append(hdr, 0x80|byte(n))
	case n <= 0xFFFF:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 0x80|127)
		var b [8]byte; binary.BigEndian.PutUint64(b[:], uint64(n)); hdr = append(hdr, b[:]...)
	}
	mask := make([]byte, 4); rand.Read(mask)
	hdr = append(hdr, mask...)
	for i := range payload { payload[i] ^= mask[i&3] }
	if _, err := c.Write(hdr); err != nil { return err }
	if n > 0 { _, err := c.Write(payload); return err }
	return nil
}

func readPayload(br *bufio.Reader, timeout time.Duration) ([]byte, error) {
	var op byte
	var out []byte
	for {
		h := make([]byte, 2)
		if _, err := io.ReadFull(br, h); err != nil { return nil, err }
		fin := h[0]&0x80 != 0
		opcode := h[0] & 0x0F
		n := int(h[1] & 0x7F)
		if n == 126 {
			var b [2]byte; io.ReadFull(br, b[:]); n = int(binary.BigEndian.Uint16(b[:]))
		} else if n == 127 {
			var b [8]byte; io.ReadFull(br, b[:]); n = int(binary.BigEndian.Uint64(b[:]))
		}
		p := make([]byte, n); if n > 0 { io.ReadFull(br, p) }
		if opcode != 0 { op = opcode }
		out = append(out, p...)
		if fin { break }
	}
	if op == 0x2 {
		hl := int(binary.BigEndian.Uint32(out[:4]))
		return out[4+hl:], nil
	}
	return nil, nil
}

func fail(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...); os.Exit(1) }
