package main

// dialTestWS is a test-only WebSocket client dialer that returns a raw
// connection we can read/write frames on directly.

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"rmm/internal/proto"
)

type testWS struct {
	conn net.Conn
	br   *bufio.Reader
	wmu  sync.Mutex
}

func dialTestWS(rawURL string) (*testWS, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if err != nil {
		return nil, err
	}
	keyBytes := make([]byte, 16)
	_, _ = rand.Read(keyBytes)
	key := base64.StdEncoding.EncodeToString(keyBytes)

	req := "GET " + u.RequestURI() + " HTTP/1.1\r\nHost: " + u.Host + "\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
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
	if resp.StatusCode != 101 {
		conn.Close()
		return nil, fmt.Errorf("handshake rejected: %s", resp.Status)
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if !strings.EqualFold(resp.Header.Get("Sec-Websocket-Accept"), base64.StdEncoding.EncodeToString(sum[:])) {
		conn.Close()
		return nil, fmt.Errorf("bad accept")
	}
	return &testWS{conn: conn, br: br}, nil
}

func (c *testWS) writeFrame(op byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	hdr := []byte{0x80 | op}
	n := len(payload)
	switch {
	case n <= 125:
		hdr = append(hdr, 0x80|byte(n))
	case n <= 0xFFFF:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 0x80|127)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		hdr = append(hdr, b[:]...)
	}
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	hdr = append(hdr, mask[:]...)
	m := make([]byte, n)
	for i := 0; i < n; i++ {
		m[i] = payload[i] ^ mask[i&3]
	}
	if _, err := c.conn.Write(hdr); err != nil {
		return err
	}
	_, err := c.conn.Write(m)
	return err
}

func (c *testWS) sendJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.writeFrame(0x1, b)
}

func (c *testWS) sendFrame(h proto.DesktopMsg, payload []byte) error {
	if payload != nil {
		h.Len = len(payload)
	}
	b, err := json.Marshal(h)
	if err != nil {
		return err
	}
	if payload == nil {
		return c.writeFrame(0x1, b)
	}
	buf := make([]byte, 4, 4+len(b)+len(payload))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(b)))
	buf = append(buf, b...)
	buf = append(buf, payload...)
	return c.writeFrame(0x2, buf)
}

// readMsg decodes the single-frame envelope: [4-byte hdr len][JSON][payload].
func (c *testWS) readMsg(timeout time.Duration) (proto.DesktopMsg, []byte, error) {
	var h proto.DesktopMsg
	op, data, err := c.readFrame(timeout)
	if err != nil {
		return h, nil, err
	}
	if op == 0x2 {
		if len(data) < 4 {
			return h, nil, fmt.Errorf("short envelope")
		}
		hl := int(binary.BigEndian.Uint32(data[:4]))
		if 4+hl > len(data) {
			return h, nil, fmt.Errorf("bad hdr len")
		}
		if err := json.Unmarshal(data[4:4+hl], &h); err != nil {
			return h, nil, err
		}
		return h, data[4+hl:], nil
	}
	if err := json.Unmarshal(data, &h); err != nil {
		return h, nil, err
	}
	return h, nil, nil
}

func (c *testWS) readFrame(timeout time.Duration) (byte, []byte, error) {
	_ = c.conn.SetReadDeadline(time.Now().Add(timeout))
	var op byte
	var out []byte
	if c.br.Buffered() > 0 {
		// buffered bytes already read past the handshake SHOULD still be read
		// via c.br; this branch exists only to make that visible in failures.
	}
	for {
		h := make([]byte, 2)
		if _, err := io.ReadFull(c.br, h); err != nil {
			return 0, nil, err
		}
		fin := h[0]&0x80 != 0
		opcode := h[0] & 0x0F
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
		p := make([]byte, n)
		if n > 0 {
			if _, err := io.ReadFull(c.br, p); err != nil {
				return 0, nil, err
			}
		}
		if opcode != 0x0 {
			op = opcode
		}
		out = append(out, p...)
		if fin {
			return op, out, nil
		}
	}
}

func (c *testWS) close() { c.conn.Close() }
