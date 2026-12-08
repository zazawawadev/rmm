package main

// Shell hub integration tests: real HTTP server + real WebSocket, no PTY (the
// agent side is simulated). Verifies ticket single-use, agent->viewer relay and
// viewer->agent relay.

import (
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"rmm/internal/proto"
	"rmm/internal/store"
)

func newShellTestServer(t *testing.T) (*server, *httptest.Server) {
	t.Helper()
	st := store.NewMemory()
	s := newServer(st, nil, nil, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/shell", s.handleAgentShell)
	mux.HandleFunc("/admin/api/v1/shell/start", s.handleShellStart)
	mux.HandleFunc("/admin/api/v1/shell/", s.handleShellSessionRoute)
	mux.HandleFunc("/admin/api/v1/shell", s.handleShellList)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return s, ts
}

func readShellTest(c *testWS, timeout time.Duration) (proto.ShellMsg, []byte, error) {
	var h proto.ShellMsg
	op, data, err := c.readFrame(timeout)
	if err != nil {
		return h, nil, err
	}
	if op == 0x2 {
		if len(data) < 4 {
			return h, nil, nil
		}
		hl := int(binary.BigEndian.Uint32(data[:4]))
		_ = json.Unmarshal(data[4:4+hl], &h)
		return h, data[4+hl:], nil
	}
	_ = json.Unmarshal(data, &h)
	return h, nil, nil
}

func sendShellTest(c *testWS, h proto.ShellMsg, payload []byte) error {
	b, _ := json.Marshal(h)
	if payload == nil {
		return c.writeFrame(0x1, b)
	}
	buf := make([]byte, 4, 4+len(b)+len(payload))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(b)))
	buf = append(buf, b...)
	buf = append(buf, payload...)
	return c.writeFrame(0x2, buf)
}

func TestShellTicketSingleUse(t *testing.T) {
	s, ts := newShellTestServer(t)
	seedAgent(t, s, "ag-1")

	resp, err := http.Post(ts.URL+"/admin/api/v1/shell/start", "application/json",
		strings.NewReader(`{"agent_id":"ag-1"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("start: %d", resp.StatusCode)
	}
	tk, ok := s.st.NextTask(t.Context(), "ag-1")
	if !ok || tk.Kind != "shell_start" {
		t.Fatalf("shell_start not queued (ok=%v kind=%q)", ok, tk.Kind)
	}
	var p proto.ShellStartPayload
	json.Unmarshal(tk.Payload, &p)

	url := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/shell?session=" + p.Session + "&ticket=" + p.Ticket
	wc, err := dialTestWS(url)
	if err != nil {
		t.Fatalf("first redeem: %v", err)
	}
	wc.close()
	if _, err := dialTestWS(url); err == nil {
		t.Fatal("ticket reusable")
	}
}

func TestShellRelayBothWays(t *testing.T) {
	s, ts := newShellTestServer(t)
	seedAgent(t, s, "ag-2")
	resp, _ := http.Post(ts.URL+"/admin/api/v1/shell/start", "application/json",
		strings.NewReader(`{"agent_id":"ag-2","rows":30,"cols":80}`))
	resp.Body.Close()
	tk, _ := s.st.NextTask(t.Context(), "ag-2")
	var p proto.ShellStartPayload
	json.Unmarshal(tk.Payload, &p)

	base := "ws" + strings.TrimPrefix(ts.URL, "http")
	agentWS, err := dialTestWS(base + "/api/v1/shell?session=" + p.Session + "&ticket=" + p.Ticket)
	if err != nil {
		t.Fatal(err)
	}
	defer agentWS.close()

	viewer, err := dialTestWS(base + "/admin/api/v1/shell/" + p.Session + "/view")
	if err != nil {
		t.Fatal(err)
	}
	defer viewer.close()

	// The relay registers the viewer asynchronously after the websocket
	// upgrade completes. Without this short settle the agent can write before
	// the viewer is attached and the bytes are dropped — the test then fails on
	// a loaded CI runner while passing locally.
	time.Sleep(150 * time.Millisecond)

	// agent -> viewer
	if err := sendShellTest(agentWS, proto.ShellMsg{Type: proto.ShellData}, []byte("hello-term")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	got := ""
	for time.Now().Before(deadline) {
		_, payload, err := readShellTest(viewer, 2*time.Second)
		if err != nil {
			break
		}
		got += string(payload)
		if strings.Contains(got, "hello-term") {
			break
		}
	}
	if !strings.Contains(got, "hello-term") {
		t.Fatalf("viewer did not receive agent bytes, got %q", got)
	}

	// viewer -> agent
	if err := sendShellTest(viewer, proto.ShellMsg{Type: proto.ShellData}, []byte("ls -la\r")); err != nil {
		t.Fatal(err)
	}
	got2 := ""
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, payload, err := readShellTest(agentWS, 2*time.Second)
		if err != nil {
			break
		}
		got2 += string(payload)
		if strings.Contains(got2, "ls -la") {
			break
		}
	}
	if !strings.Contains(got2, "ls -la") {
		t.Fatalf("agent did not receive viewer bytes, got %q", got2)
	}
}
