// Package ws is a minimal RFC 6455 WebSocket implementation shared by the agent
// (client role) and the server (server role).
//
// Why hand-rolled: only text/binary data frames, ping/pong and close are
// needed. A small auditable surface beats a dependency in a component that must
// be reproducible and reviewable.
//
// Deliberately not implemented: permessage-deflate, subprotocol negotiation,
// >8 MiB frames.
//
// Message envelope (used by the desktop tunnel): when a message carries a binary
// payload it is sent as ONE binary frame:
//
//	[4-byte big-endian header length][JSON header][payload]
//
// A text frame with FIN=0 followed by a binary frame is indistinguishable from a
// fragmented text message, so that pattern is never emitted.
package ws

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Opcodes.
const (
	OpCont   = 0x0
	OpText   = 0x1
	OpBinary = 0x2
	OpClose  = 0x8
	OpPing   = 0x9
	OpPong   = 0xA
)

// MaxFrame caps a single frame. JPEG frames are well under this.
const MaxFrame = 8 << 20

// ErrClosed is returned when writing to a closed connection.
var ErrClosed = errors.New("ws: closed")

const guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// Conn is one WebSocket connection. Safe for concurrent writes.
type Conn struct {
	conn net.Conn
	br   *bufio.Reader

	wmu    sync.Mutex
	closed bool

	// Server is true for the server side of the connection (writes unmasked
	// frames, expects masked client frames).
	Server bool
}

// HeaderHasToken reports whether a comma-separated header contains token
// (case-insensitive), e.g. "Connection: keep-alive, Upgrade".
func HeaderHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, p := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(p), token) {
				return true
			}
		}
	}
	return false
}

// Upgrade performs the server handshake and returns the accepted connection.
func Upgrade(w http.ResponseWriter, r *http.Request) (*Conn, error) {
	if !HeaderHasToken(r.Header, "Connection", "upgrade") ||
		!HeaderHasToken(r.Header, "Upgrade", "websocket") {
		http.Error(w, "expected websocket upgrade", http.StatusBadRequest)
		return nil, errors.New("ws: not an upgrade request")
	}
	if r.Header.Get("Sec-Websocket-Version") != "13" {
		http.Error(w, "unsupported websocket version", http.StatusUpgradeRequired)
		return nil, errors.New("ws: bad version")
	}
	key := r.Header.Get("Sec-Websocket-Key")
	if key == "" {
		http.Error(w, "missing websocket key", http.StatusBadRequest)
		return nil, errors.New("ws: missing key")
	}
	sum := sha1.Sum([]byte(key + guid))
	accept := base64.StdEncoding.EncodeToString(sum[:])

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return nil, errors.New("ws: hijack unsupported")
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := conn.Write([]byte(resp)); err != nil {
		conn.Close()
		return nil, err
	}
	return &Conn{conn: conn, br: brw.Reader, Server: true}, nil
}

// Dial connects as a client to a ws:// URL (wss:// is rejected for now: the
// agent dials the plain-HTTP C2 URL, TLS is expected at the proxy).
func Dial(rawURL string, timeout time.Duration) (*Conn, error) {
	u, err := parseWSURL(rawURL)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("tcp", u.host, timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	kb := make([]byte, 16)
	_, _ = rand.Read(kb)
	key := base64.StdEncoding.EncodeToString(kb)

	req := "GET " + u.requestURI + " HTTP/1.1\r\n" +
		"Host: " + u.host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		conn.Close()
		return nil, fmt.Errorf("ws: upgrade rejected: %s", resp.Status)
	}
	sum := sha1.Sum([]byte(key + guid))
	if !strings.EqualFold(resp.Header.Get("Sec-Websocket-Accept"),
		base64.StdEncoding.EncodeToString(sum[:])) {
		conn.Close()
		return nil, errors.New("ws: bad accept key")
	}
	_ = conn.SetDeadline(time.Time{})
	return &Conn{conn: conn, br: br}, nil
}

type wsURL struct {
	host, requestURI string
}

func parseWSURL(raw string) (wsURL, error) {
	switch {
	case strings.HasPrefix(raw, "ws://"):
		raw = raw[5:]
	case strings.HasPrefix(raw, "wss://"):
		return wsURL{}, errors.New("ws: wss not supported yet (terminate TLS at the proxy)")
	default:
		return wsURL{}, errors.New("ws: URL must start with ws://")
	}
	i := strings.IndexByte(raw, '/')
	if i < 0 {
		return wsURL{}, errors.New("ws: URL missing path")
	}
	return wsURL{host: raw[:i], requestURI: raw[i:]}, nil
}

// WriteFrame writes one frame, masking when acting as the client.
func (c *Conn) WriteFrame(op byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.writeFrameLocked(op, payload)
}

func (c *Conn) writeFrameLocked(op byte, payload []byte) error {
	if c.closed {
		return ErrClosed
	}
	hdr := []byte{0x80 | op}
	n := len(payload)
	maskBit := byte(0)
	if !c.Server {
		maskBit = 0x80
	}
	switch {
	case n <= 125:
		hdr = append(hdr, maskBit|byte(n))
	case n <= 0xFFFF:
		hdr = append(hdr, maskBit|126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, maskBit|127)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		hdr = append(hdr, b[:]...)
	}
	if !c.Server {
		var mask [4]byte
		_, _ = rand.Read(mask[:])
		hdr = append(hdr, mask[:]...)
		for i := range payload {
			payload[i] ^= mask[i&3]
		}
	}
	if _, err := c.conn.Write(hdr); err != nil {
		return err
	}
	if n > 0 {
		_, err := c.conn.Write(payload)
		return err
	}
	return nil
}

// SendJSON sends a header-only text message.
func (c *Conn) SendJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.WriteFrame(OpText, b)
}

// SendEnvelope sends a JSON header plus optional payload in one frame.
func (c *Conn) SendEnvelope(v any, payload []byte) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if payload == nil {
		return c.WriteFrame(OpText, b)
	}
	buf := make([]byte, 4, 4+len(b)+len(payload))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(b)))
	buf = append(buf, b...)
	buf = append(buf, payload...)
	return c.WriteFrame(OpBinary, buf)
}

// ReadMessage reads one logical message and returns the raw frame opcode plus
// the bytes. Use DecodeEnvelope to split header and payload.
func (c *Conn) ReadMessage(timeout time.Duration) (byte, []byte, error) {
	if timeout > 0 {
		_ = c.conn.SetReadDeadline(time.Now().Add(timeout))
	}
	var op byte
	var out []byte
	for {
		h := make([]byte, 2)
		if _, err := io.ReadFull(c.br, h); err != nil {
			return 0, nil, err
		}
		fin := h[0]&0x80 != 0
		opcode := h[0] & 0x0F
		masked := h[1]&0x80 != 0
		if maskUnsupported(c.Server, masked) {
			return 0, nil, errors.New("ws: unexpected masking")
		}
		n := int(h[1] & 0x7F)
		switch n {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(c.br, b[:]); err != nil {
				return 0, nil, err
			}
			n = int(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(c.br, b[:]); err != nil {
				return 0, nil, err
			}
			n = int(binary.BigEndian.Uint64(b[:]))
		}
		if n > MaxFrame {
			return 0, nil, fmt.Errorf("ws: frame too large: %d", n)
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, mask[:]); err != nil {
				return 0, nil, err
			}
		}
		p := make([]byte, n)
		if n > 0 {
			if _, err := io.ReadFull(c.br, p); err != nil {
				return 0, nil, err
			}
			if masked {
				for i := range p {
					p[i] ^= mask[i&3]
				}
			}
		}
		if opcode != OpCont {
			op = opcode
		}
		out = append(out, p...)
		if fin {
			return op, out, nil
		}
	}
}

// maskUnsupported: servers must receive masked frames, clients unmasked ones.
// Being lenient here would hide real bugs, so reject the wrong direction.
func maskUnsupported(isServer, masked bool) bool {
	return isServer && !masked
}

// DecodeEnvelope splits a binary envelope into header + payload. For a text
// message it just unmarshals the header.
func DecodeEnvelope(op byte, data []byte, v any) ([]byte, error) {
	if op == OpBinary {
		if len(data) < 4 {
			return nil, errors.New("ws: short envelope")
		}
		hl := int(binary.BigEndian.Uint32(data[:4]))
		if hl < 0 || 4+hl > len(data) {
			return nil, errors.New("ws: bad header length")
		}
		if err := json.Unmarshal(data[4:4+hl], v); err != nil {
			return nil, err
		}
		return data[4+hl:], nil
	}
	if err := json.Unmarshal(data, v); err != nil {
		return nil, err
	}
	return nil, nil
}

// Close sends a close frame (best effort) and shuts the socket.
func (c *Conn) Close() error {
	c.wmu.Lock()
	already := c.closed
	c.closed = true
	if !already {
		hdr := []byte{0x80 | OpClose}
		if c.Server {
			hdr = append(hdr, 0)
		} else {
			hdr = append(hdr, 0x80, 0, 0, 0, 0)
		}
		_, _ = c.conn.Write(hdr)
	}
	c.wmu.Unlock()
	return c.conn.Close()
}
