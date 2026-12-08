package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"rmm/internal/store"
)

func TestDesktopViewerPage(t *testing.T) {
	st := store.NewMemory()
	s := newServer(st, nil, nil, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/api/v1/desktop/start", s.handleDesktopStart)
	mux.HandleFunc("/admin/api/v1/desktop/", s.handleDesktopSessionRoute)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	if err := st.CreateAgent(t.Context(), store.Agent{ID: "v1", OrgID: "t"}, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(ts.URL+"/admin/api/v1/desktop/start", "application/json",
		strings.NewReader(`{"agent_id":"v1"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	tk, ok := st.NextTask(t.Context(), "v1")
	if !ok {
		t.Fatal("no task")
	}
	var p struct {
		Session string `json:"session"`
	}
	if err := jsonUnmarshal(tk.Payload, &p); err != nil {
		t.Fatal(err)
	}

	// Known session renders the viewer.
	r2, err := http.Get(ts.URL + "/admin/api/v1/desktop/" + p.Session + "/view")
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Body.Close()
	if r2.StatusCode != 200 {
		t.Fatalf("status %d", r2.StatusCode)
	}
	if ct := r2.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("content-type %q", ct)
	}
	body := make([]byte, 4096)
	n, _ := r2.Body.Read(body)
	html := string(body[:n])
	for _, want := range []string{"<canvas", "WebSocket", "/ws'", p.Session} {
		if !strings.Contains(html, want) {
			t.Fatalf("viewer HTML missing %q", want)
		}
	}

	// Unknown session is rejected, not a blank page.
	r3, _ := http.Get(ts.URL + "/admin/api/v1/desktop/nope/view")
	if r3.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown session status %d", r3.StatusCode)
	}
	r3.Body.Close()
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
