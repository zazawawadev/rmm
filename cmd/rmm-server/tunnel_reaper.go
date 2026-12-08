package main

// Tunnel reaper + explicit stop. A "waiting" session whose agent never dialed
// (ticket expired, or the agent went away) must not leak its listener, its
// session entry, or its ticket forever. Mirrors desktopHub.reaper.

import (
	"log"
	"net/http"
	"strings"
	"time"

	"rmm/internal/proto"
)

func (h *tunnelHub) reaper() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for range t.C {
		now := time.Now()
		h.mu.Lock()
		for sid, s := range h.sessions {
			s.mu.Lock()
			// Reap if the ticket expired and no agent ever attached, or the
			// session was marked closed (agent pump defer handles that, but
			// belt-and-braces).
			stale := (s.agent == nil && now.After(s.ticketAt)) || s.closed
			s.mu.Unlock()
			if stale {
				if ln := h.listen[sid]; ln != nil {
					_ = ln.Close()
					delete(h.listen, sid)
				}
				delete(h.sessions, sid)
				delete(h.byTicket, s.ticket)
				log.Printf("tunnel: reaped stale session=%s mode=%s", sid, s.info.Mode)
			}
		}
		h.mu.Unlock()
	}
}

// stop tears down a session on operator request: closes the listener, marks the
// session closed, and (if an agent is attached) sends TunBye so it stops.
func (h *tunnelHub) stop(sid string) bool {
	h.mu.Lock()
	s := h.sessions[sid]
	ln := h.listen[sid]
	if ln != nil {
		_ = ln.Close()
		delete(h.listen, sid)
	}
	h.mu.Unlock()
	if s == nil {
		return false
	}
	s.mu.Lock()
	agent := s.agent
	s.closed = true
	s.mu.Unlock()
	if agent != nil {
		s.wmu.Lock()
		_ = agent.SendJSON(proto.TunnelMsg{Type: proto.TunBye})
		s.wmu.Unlock()
	}
	delete(h.sessions, sid)
	return true
}

// handleTunnelStop: POST /admin/api/v1/tunnel/{session}/stop
func (s *server) handleTunnelStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	// path: /admin/api/v1/tunnel/<sid>/stop
	rest := strings.TrimPrefix(r.URL.Path, "/admin/api/v1/tunnel/")
	rest = strings.TrimSuffix(rest, "/stop")
	sid := strings.Trim(rest, "/")
	if sid == "" {
		writeErr(w, http.StatusBadRequest, "missing session")
		return
	}
	if !s.tunnels.stop(sid) {
		writeErr(w, http.StatusNotFound, "unknown session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "stopped", "session": sid})
}
