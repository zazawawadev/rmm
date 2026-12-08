//go:build linux

package main

// End-to-end desktop test against a REAL compositor.
//
//   operator -> server -> desktop_start task -> agent dials out -> live frames
//
// Uses the actual agent session runner (runDesktopSessionWith) and the real
// wlr-screencopy backend — nothing is faked except the operator, which is a
// test WebSocket client.
//
// Requires a compositor that advertises zwlr_screencopy_manager_v1:
//   export XDG_RUNTIME_DIR=/tmp/nest WAYLAND_DISPLAY=wayland-0 RMM_CAPTURE=wayland
// Skipped (loudly) otherwise.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"rmm/internal/proto"
	rws "rmm/internal/ws"
)

func TestAgentDesktopLiveCompositor(t *testing.T) {
	if os.Getenv("WAYLAND_DISPLAY") == "" {
		t.Skip("SKIPPED (not a pass): no WAYLAND_DISPLAY, no compositor")
	}
	if err := captureAvailable(); err != nil {
		t.Skipf("SKIPPED (not a pass): %v", err)
	}

	relay := &liveRelay{msgs: make(chan relayed, 256), agent: make(chan *rws.Conn, 1)}
	ts := httptest.NewServer(http.HandlerFunc(relay.handle))
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/desktop?session=live&ticket=live"
	done := make(chan error, 1)
	go func() {
		done <- runDesktopSessionWith(wsURL, 10, 60, 0, "x11grab", "") // → newCaptureImpl → screencopy
	}()

	var conn *rws.Conn
	select {
	case conn = <-relay.agent:
	case <-time.After(10 * time.Second):
		t.Fatal("agent never connected to the tunnel")
	}
	defer conn.Close()

	got := 0
	deadline := time.After(25 * time.Second)
	for got < 3 {
		select {
		case m := <-relay.msgs:
			if m.hdr.Type != proto.DesktopFrame {
				continue
			}
			p := m.payload
			if len(p) < 1000 || p[0] != 0xFF || p[1] != 0xD8 {
				t.Fatalf("frame %d not a real JPEG (len=%d)", got, len(p))
			}
			got++
			t.Logf("live frame %d: %d bytes (luma sample %02x)", got, len(p), p[len(p)/2])
		case <-deadline:
			t.Fatalf("timeout: %d frames", got)
		}
	}

	_ = conn.SendJSON(proto.DesktopMsg{Type: proto.DesktopStop})
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("session did not stop")
	}
}

type liveRelay struct {
	msgs  chan relayed
	agent chan *rws.Conn
}

func (r *liveRelay) handle(w http.ResponseWriter, req *http.Request) {
	c, err := rws.Upgrade(w, req)
	if err != nil {
		return
	}
	select {
	case r.agent <- c:
	default:
	}
	_ = c.SendJSON(proto.DesktopMsg{Type: proto.DesktopStart, FPS: 10, Quality: 60})
	for {
		op, data, err := c.ReadMessage(0)
		if err != nil {
			return
		}
		var m proto.DesktopMsg
		payload, err := rws.DecodeEnvelope(op, data, &m)
		if err != nil {
			return
		}
		if m.Type == proto.DesktopHello || m.Type == proto.DesktopFrame {
			select {
			case r.msgs <- relayed{hdr: m, payload: payload}:
			default:
			}
		}
		if m.Type == proto.DesktopBye {
			return
		}
	}
}
