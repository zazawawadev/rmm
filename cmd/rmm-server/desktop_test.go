package main

// Desktop tunnel tests. These run the real HTTP server + real WebSocket
// handshake; only screen capture is faked (no X server in CI).

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"rmm/internal/proto"
	"rmm/internal/store"
)

func newTestServer(t *testing.T) (*server, *httptest.Server) {
	t.Helper()
	st := store.NewMemory()
	s := newServer(st, nil, nil, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/desktop", s.handleAgentDesktop)
	mux.HandleFunc("/admin/api/v1/desktop/start", s.handleDesktopStart)
	mux.HandleFunc("/admin/api/v1/desktop/", s.handleDesktopSessionRoute)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return s, ts
}

func seedAgent(t *testing.T, s *server, id string) {
	t.Helper()
	if err := s.st.CreateAgent(t.Context(), store.Agent{
		ID: id, OrgID: "t", Hostname: "h", OS: "linux", Arch: "amd64",
		EnrolledAt: time.Now(), LastSeen: time.Now(),
	}, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
}

// startSession POSTs the operator entry point, then reads the queued task to
// obtain the ticket the agent would receive.
func startSession(t *testing.T, s *server, ts *httptest.Server, agentID string) (string, proto.DesktopStartPayload) {
	t.Helper()
	resp, err := http.Post(ts.URL+"/admin/api/v1/desktop/start", "application/json",
		strings.NewReader(`{"agent_id":"`+agentID+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("start: %d %s", resp.StatusCode, b)
	}
	tk, ok := s.st.NextTask(t.Context(), agentID)
	if !ok || tk.Kind != "desktop_start" {
		t.Fatalf("desktop_start task not queued (ok=%v kind=%q)", ok, tk.Kind)
	}
	var p proto.DesktopStartPayload
	if err := json.Unmarshal(tk.Payload, &p); err != nil {
		t.Fatal(err)
	}
	return p.Session, p
}

// wsURL builds the agent tunnel URL for a httptest server.
func wsURL(ts *httptest.Server, session, ticket string) string {
	return "ws" + strings.TrimPrefix(ts.URL, "http") +
		"/api/v1/desktop?session=" + session + "&ticket=" + ticket
}

// wsURLOf kept as an alias so earlier test bodies read naturally.
func wsURLOf(ts *httptest.Server, session, ticket string) string { return wsURL(ts, session, ticket) }

func TestDesktopTicketIsSingleUse(t *testing.T) {
	s, ts := newTestServer(t)
	seedAgent(t, s, "agent-1")

	sid, p := startSession(t, s, ts, "agent-1")
	if sid != p.Session {
		t.Fatalf("session mismatch %s vs %s", sid, p.Session)
	}

	// First redeem: handshake must reach 101.
	url := wsURLOf(ts, p.Session, p.Ticket)
	wc, err := dialTestWS(url)
	if err != nil {
		t.Fatalf("first redeem failed: %v", err)
	}
	wc.close()

	// Second redeem of the SAME ticket must be rejected.
	if _, err := dialTestWS(url); err == nil {
		t.Fatal("ticket was reusable")
	}
}

func TestDesktopRejectsBadTicket(t *testing.T) {
	s, ts := newTestServer(t)
	seedAgent(t, s, "agent-2")

	if _, err := dialTestWS(wsURL(ts, "x", "nope")); err == nil {
		t.Fatal("bogus ticket accepted")
	}
}

// TestDesktopFrameAndInputRelay is the important one: agent connects, sends a
// frame, operator receives it, operator sends input, agent receives it.
func TestDesktopFrameAndInputRelay(t *testing.T) {
	s, ts := newTestServer(t)
	seedAgent(t, s, "agent-3")

	sid, p := startSession(t, s, ts, "agent-3")

	agentWS, err := dialTestWS(wsURLOf(ts, sid, p.Ticket))
	if err != nil {
		t.Fatal(err)
	}
	defer agentWS.close()

	// Server should immediately send `start`.
	start, _, err := agentWS.readMsg(2 * time.Second)
	if err != nil {
		t.Fatalf("expected start message: %v", err)
	}
	if start.Type != proto.DesktopStart {
		t.Fatalf("got %q want start", start.Type)
	}

	// Agent announces screen size, then pushes one JPEG frame.
	if err := agentWS.sendJSON(proto.DesktopMsg{Type: proto.DesktopHello, Width: 1920, Height: 1080}); err != nil {
		t.Fatal(err)
	}
	// The hub applies hello asynchronously; wait until it landed so the viewer
	// sees the right dimensions.
	sess := s.desktop.get(sid)
	waitFor(t, 2*time.Second, func() bool {
		sess.mu.Lock()
		defer sess.mu.Unlock()
		return sess.info.Width == 1920
	})
	fakeJPEG := []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x01, 0x02, 0x03, 0xFF, 0xD9}
	if err := agentWS.sendFrame(proto.DesktopMsg{Type: proto.DesktopFrame, Seq: 1, Codec: "jpeg", Width: 1920, Height: 1080}, fakeJPEG); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, func() bool {
		sess.mu.Lock()
		defer sess.mu.Unlock()
		return sess.lastFrame != nil
	})

	// Operator attaches and must get a hello + the replayed last frame.
	// Go 1.22+ ServeMux redirects a path with "//" in it, so never build
	// "{session}/ws" from an empty prefix.
	viewerURL := "ws" + strings.TrimPrefix(ts.URL, "http") +
		"/admin/api/v1/desktop/" + sid + "/ws"
	viewer, err := dialTestWS(viewerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer viewer.close()

	gotFrame := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !gotFrame {
		m, payload, err := viewer.readMsg(3 * time.Second)
		if err != nil {
			t.Fatalf("viewer read: %v", err)
		}
		if m.Type == proto.DesktopFrame && string(payload) == string(fakeJPEG) {
			gotFrame = true
		}
	}
	if !gotFrame {
		t.Fatal("viewer never received the replayed frame")
	}

	// Viewer sends keyboard input; the agent must receive it verbatim.
	in := proto.DesktopMsg{Type: proto.DesktopInput, Input: &proto.InputEvent{Kind: "key_down", Key: "Return"}}
	if err := viewer.sendJSON(in); err != nil {
		t.Fatal(err)
	}
	for {
		m, _, err := agentWS.readMsg(3 * time.Second)
		if err != nil {
			t.Fatalf("agent read: %v", err)
		}
		if m.Type == proto.DesktopInput {
			if m.Input == nil || m.Input.Key != "Return" {
				t.Fatalf("input mangled: %+v", m.Input)
			}
			return // success
		}
	}
}

func TestDesktopURLBuilding(t *testing.T) {
	desktopURL := func(base, s, tk string) string {
		b := strings.TrimRight(base, "/")
		b = strings.Replace(b, "https://", "wss://", 1)
		b = strings.Replace(b, "http://", "ws://", 1)
		return b + "/api/v1/desktop?session=" + s + "&ticket=" + tk
	}
	if got := desktopURL("http://127.0.0.1:8080", "s", "t"); got != "ws://127.0.0.1:8080/api/v1/desktop?session=s&ticket=t" {
		t.Fatalf("http: %s", got)
	}
	if got := desktopURL("https://c2.example", "s", "t"); got != "wss://c2.example/api/v1/desktop?session=s&ticket=t" {
		t.Fatalf("https: %s", got)
	}
}

func TestDesktopSessionInfoEndpoint(t *testing.T) {
	s, ts := newTestServer(t)
	seedAgent(t, s, "agent-4")

	sid, _ := startSession(t, s, ts, "agent-4")
	resp, err := http.Get(ts.URL + "/admin/api/v1/desktop/" + sid)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var info proto.DesktopSession
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		t.Fatal(err)
	}
	if info.Session != sid || info.State != "waiting" || info.AgentID != "agent-4" {
		t.Fatalf("bad session info: %+v", info)
	}
}

// waitFor polls cond until true or the timeout elapses.
func waitFor(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("waitFor: condition not met in time")
}
