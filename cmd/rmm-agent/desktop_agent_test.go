package main

// True agent-side desktop test: the agent's own session runner dials out to a
// real WebSocket server, streams REAL JPEG frames (ffmpeg/lavfi), a fake
// operator receives them, and the operator's stop closes the session.
//
// No X server required, so this runs in CI. It is the closest thing to a real
// desktop session provable on a headless host.

import (
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"rmm/internal/proto"
	rws "rmm/internal/ws"
)

type relayed struct {
	hdr     proto.DesktopMsg
	payload []byte
}

type testServer struct {
	sessions chan *testSession
}

type testSession struct {
	asAgent *rws.Conn // server side of the agent socket
	msgs    chan relayed
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestAgentDesktopStreamsRealFrames(t *testing.T) {
	if _, err := exec.LookPath("ffmpeg"); err != nil {
		t.Skip("ffmpeg not installed")
	}
	tsrv := &testServer{sessions: make(chan *testSession, 1)}
	ts := httptest.NewServer(http.HandlerFunc(tsrv.handle))
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/desktop?session=s1&ticket=t1"
	done := make(chan error, 1)
	go func() {
		done <- runDesktopSessionWith(wsURL, 10, 50, 640, "lavfi", "testsrc=size=320x240:rate=10")
	}()

	var sess *testSession
	select {
	case sess = <-tsrv.sessions:
	case <-time.After(10 * time.Second):
		t.Fatal("agent never connected")
	}

	gotHello, gotFrames := false, 0
	deadline := time.After(25 * time.Second)
loop:
	for gotFrames < 3 {
		select {
		case m := <-sess.msgs:
			switch m.hdr.Type {
			case proto.DesktopHello:
				gotHello = true
				if m.hdr.Width == 0 || m.hdr.Height == 0 {
					t.Fatalf("hello has no size: %+v", m.hdr)
				}
			case proto.DesktopFrame:
				p := m.payload
				if len(p) < 4 || p[0] != 0xFF || p[1] != 0xD8 {
					t.Fatalf("frame %d is not a JPEG: %x", gotFrames, p[:minInt(4, len(p))])
				}
				if p[len(p)-2] != 0xFF || p[len(p)-1] != 0xD9 {
					t.Fatalf("frame %d missing EOI", gotFrames)
				}
				gotFrames++
				if gotFrames >= 3 {
					break loop
				}
			}
		case <-deadline:
			t.Fatalf("timeout: hello=%v frames=%d", gotHello, gotFrames)
		}
	}
	if !gotHello {
		t.Fatal("never received hello")
	}
	t.Logf("received %d real JPEG frames", gotFrames)

	// Operator stop must end the session cleanly.
	_ = sess.asAgent.SendJSON(proto.DesktopMsg{Type: proto.DesktopStop})
	select {
	case err := <-done:
		if err != nil && !strings.Contains(err.Error(), "closed") {
			t.Fatalf("session ended with error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("session did not stop")
	}
}

func (tsrv *testServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("ticket") != "t1" {
		http.Error(w, "bad ticket", http.StatusUnauthorized)
		return
	}
	c, err := rws.Upgrade(w, r)
	if err != nil {
		return
	}
	sess := &testSession{asAgent: c, msgs: make(chan relayed, 64)}
	tsrv.sessions <- sess
	defer c.Close()

	_ = c.SendJSON(proto.DesktopMsg{Type: proto.DesktopStart, FPS: 10, Quality: 50, MaxWidth: 640})
	for {
		op, data, err := c.ReadMessage(60 * time.Second)
		if err != nil {
			return
		}
		var m proto.DesktopMsg
		payload, err := rws.DecodeEnvelope(op, data, &m)
		if err != nil {
			return
		}
		switch m.Type {
		case proto.DesktopHello, proto.DesktopFrame:
			select {
			case sess.msgs <- relayed{hdr: m, payload: payload}:
			default:
			}
		case proto.DesktopStop, proto.DesktopBye:
			return
		}
	}
}
