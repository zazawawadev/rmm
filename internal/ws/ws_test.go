package ws

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEnvelopeRoundTrip(t *testing.T) {
	a, b := net.Pipe()
	srv := &Conn{conn: a, br: bufio.NewReader(a), Server: true}
	cli := &Conn{conn: b, br: bufio.NewReader(b)}

	type hdr struct {
		Type string `json:"type"`
		Len  int    `json:"len"`
	}
	payload := []byte{0xFF, 0xD8, 1, 2, 3, 0xFF, 0xD9}
	go func() { _ = srv.SendEnvelope(hdr{Type: "frame", Len: len(payload)}, payload) }()

	op, data, err := cli.ReadMessage(2 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var got hdr
	gotPayload, err := DecodeEnvelope(op, data, &got)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != "frame" || got.Len != len(payload) {
		t.Fatalf("header = %+v", got)
	}
	if string(gotPayload) != string(payload) {
		t.Fatalf("payload mismatch: %x", gotPayload)
	}
}

func TestClientMasksServerDoesNot(t *testing.T) {
	a, b := net.Pipe()
	srv := &Conn{conn: a, br: bufio.NewReader(a), Server: true}
	cli := &Conn{conn: b, br: bufio.NewReader(b)}

	go func() { _ = cli.SendJSON(map[string]string{"hi": "there"}) }()

	// Read the raw header bytes to confirm the MASK bit is set.
	h := make([]byte, 2)
	if _, err := io.ReadFull(srv.br, h); err != nil {
		t.Fatal(err)
	}
	if h[1]&0x80 == 0 {
		t.Fatal("client frame was not masked")
	}
	n := int(h[1] & 0x7F)
	rest := make([]byte, 4+n)
	if _, err := io.ReadFull(srv.br, rest); err != nil {
		t.Fatal(err)
	}
}

func TestServerRejectsUnmaskedClientFrame(t *testing.T) {
	a, b := net.Pipe()
	srv := &Conn{conn: a, br: bufio.NewReader(a), Server: true}
	// Write an UNMASKED text frame as if from a client.
	go func() {
		_, _ = b.Write([]byte{0x81, 0x02, 'h', 'i'})
	}()
	if _, _, err := srv.ReadMessage(time.Second); err == nil {
		t.Fatal("server accepted an unmasked client frame")
	}
}

func TestUpgradeAndDial(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Upgrade(w, r)
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SendJSON(map[string]string{"hello": "world"})
		time.Sleep(50 * time.Millisecond)
	}))
	defer ts.Close()

	url := "ws" + strings.TrimPrefix(ts.URL, "http") + "/x"
	c, err := Dial(url, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	op, data, err := c.ReadMessage(2 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if op != OpText || !strings.Contains(string(data), "world") {
		t.Fatalf("got op=%d data=%q", op, data)
	}
}

func TestUpgradeRejectsPlainHTTP(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	if _, err := Upgrade(w, req); err == nil {
		t.Fatal("non-upgrade request accepted")
	}
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", w.Code)
	}
}

func TestDialRejectsWSS(t *testing.T) {
	if _, err := Dial("wss://example.com/x", time.Second); err == nil {
		t.Fatal("wss accepted but unimplemented")
	}
}

func TestHeaderHasToken(t *testing.T) {
	h := http.Header{}
	h.Set("Connection", "keep-alive, Upgrade")
	if !HeaderHasToken(h, "Connection", "upgrade") {
		t.Fatal("token not found")
	}
	if HeaderHasToken(h, "Connection", "close") {
		t.Fatal("false positive")
	}
}
