package main

// Server-side interactive shell hub. Same shape as the desktop/tunnel hubs:
//   1. Operator POSTs /admin/api/v1/shell/start {agent_id, rows, cols}.
//   2. Server mints a ticket, enqueues a shell_start task.
//   3. Agent dials /api/v1/shell?session=..&ticket=.. (WebSocket).
//   4. Operator opens /admin/api/v1/shell/{session}/view in the console; the
//      operator browser <-> server socket forwards bytes to the agent socket.
//
// The server is a pure relay: no PTY state, no buffering beyond the current
// frame. A single viewer at a time (a terminal is 1:1).

import (
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"rmm/internal/proto"
	"rmm/internal/store"
)

const shellTicketTTL = 60 * time.Second

type shellSession struct {
	mu       sync.Mutex
	info     proto.ShellStartPayload
	agentID  string
	state    string // waiting | live | closed
	ticketAt time.Time
	agent    *wsConn
	viewer   *wsConn
	wmu      sync.Mutex // serialises agent-socket writes
}

type shellHub struct {
	mu       sync.Mutex
	sessions map[string]*shellSession
	byTicket map[string]string
}

func newShellHub() *shellHub {
	return &shellHub{sessions: map[string]*shellSession{}, byTicket: map[string]string{}}
}

func (h *shellHub) create(agentID string, rows, cols int) (proto.ShellStartPayload, string) {
	sid := hex.EncodeToString(mustRand(16))
	ticket := randToken(32)
	exp := time.Now().Add(shellTicketTTL)
	payload := proto.ShellStartPayload{Session: sid, Ticket: ticket, Expires: exp.Unix(), Rows: rows, Cols: cols}
	s := &shellSession{info: payload, agentID: agentID, state: "waiting", ticketAt: exp}
	h.mu.Lock()
	h.sessions[sid] = s
	h.byTicket[ticket] = sid
	h.mu.Unlock()
	return payload, sid
}

func (h *shellHub) redeem(ticket string) *shellSession {
	h.mu.Lock()
	sid, ok := h.byTicket[ticket]
	delete(h.byTicket, ticket)
	var s *shellSession
	if ok {
		s = h.sessions[sid]
	}
	h.mu.Unlock()
	if !ok || s == nil {
		return nil
	}
	s.mu.Lock()
	expired := time.Now().After(s.ticketAt)
	already := s.agent != nil
	s.mu.Unlock()
	if expired || already {
		return nil
	}
	return s
}

func (h *shellHub) get(sid string) *shellSession {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sessions[sid]
}

func (h *shellHub) reaper() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for range t.C {
		now := time.Now()
		h.mu.Lock()
		for sid, s := range h.sessions {
			s.mu.Lock()
			stale := (s.agent == nil && now.After(s.ticketAt)) || s.state == "closed"
			s.mu.Unlock()
			if stale {
				delete(h.sessions, sid)
				delete(h.byTicket, s.info.Ticket)
				log.Printf("shell: reaped session=%s", sid)
			}
		}
		h.mu.Unlock()
	}
}

// ---- HTTP entries ---------------------------------------------------------

func (s *server) handleShellStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var req struct {
		AgentID string `json:"agent_id"`
		Rows    int    `json:"rows"`
		Cols    int    `json:"cols"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.AgentID == "" {
		writeErr(w, http.StatusBadRequest, "agent_id required")
		return
	}
	if _, _, ok := s.st.Agent(r.Context(), req.AgentID); !ok {
		writeErr(w, http.StatusNotFound, "unknown agent")
		return
	}
	if req.Rows <= 0 {
		req.Rows = 30
	}
	if req.Cols <= 0 {
		req.Cols = 100
	}
	payload, sid := s.shells.create(req.AgentID, req.Rows, req.Cols)
	body, _ := json.Marshal(payload)
	id := newID()
	if err := s.st.EnqueueTask(r.Context(), store.Task{
		ID: id, AgentID: req.AgentID, Kind: "shell_start", Payload: body, Created: time.Now(),
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.wake(req.AgentID)
	if s.notifier != nil {
		_ = s.notifier.NotifyTask(r.Context(), req.AgentID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": sid, "task_id": id})
}

// handleAgentShell: GET /api/v1/shell?session=..&ticket=.. (WebSocket upgrade).
func (s *server) handleAgentShell(w http.ResponseWriter, r *http.Request) {
	sess := s.shells.redeem(r.URL.Query().Get("ticket"))
	if sess == nil {
		http.Error(w, "bad or expired ticket", http.StatusForbidden)
		return
	}
	wc, err := upgradeWS(w, r)
	if err != nil {
		return
	}
	sess.mu.Lock()
	sess.agent = wc
	sess.state = "live"
	sess.mu.Unlock()
	log.Printf("shell: agent attached session=%s", sess.info.Session)
	go s.pumpShellAgent(sess, wc)
}

// handleShellSessionRoute handles:
//   GET  /admin/api/v1/shell/{sid}/view  -> operator websocket (upgrade)
//   POST /admin/api/v1/shell/{sid}/resize
//   POST /admin/api/v1/shell/{sid}/stop
//   GET  /admin/api/v1/shell            -> list
func (s *server) handleShellSessionRoute(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(r.URL.Path, "/admin/api/v1/shell/")
	switch {
	case strings.HasSuffix(p, "/view"):
		s.handleShellView(w, r, strings.TrimSuffix(p, "/view"))
	case strings.HasSuffix(p, "/resize"):
		s.handleShellResize(w, r, strings.TrimSuffix(p, "/resize"))
	case strings.HasSuffix(p, "/stop"):
		s.handleShellStop(w, r, strings.TrimSuffix(p, "/stop"))
	default:
		s.handleShellList(w, r)
	}
}

func (s *server) handleShellView(w http.ResponseWriter, r *http.Request, sid string) {
	sess := s.shells.get(strings.Trim(sid, "/"))
	if sess == nil {
		http.Error(w, "unknown session", http.StatusNotFound)
		return
	}
	wc, err := upgradeWS(w, r)
	if err != nil {
		return
	}
	sess.mu.Lock()
	sess.viewer = wc
	sess.mu.Unlock()
	// Operator -> agent
	go func() {
		for {
			h, payload, err := readShellMsg(wc)
			if err != nil {
				break
			}
			sess.mu.Lock()
			agent := sess.agent
			sess.mu.Unlock()
			if agent == nil {
				continue
			}
			sess.wmu.Lock()
			_ = agent.SendEnvelope(h, payload)
			sess.wmu.Unlock()
		}
		sess.mu.Lock()
		a := sess.agent
		sess.mu.Unlock()
		if a != nil {
			sess.wmu.Lock()
			_ = a.SendJSON(proto.ShellMsg{Type: proto.ShellBye})
			sess.wmu.Unlock()
		}
	}()
}

func (s *server) handleShellResize(w http.ResponseWriter, r *http.Request, sid string) {
	sess := s.shells.get(strings.Trim(sid, "/"))
	if sess == nil {
		writeErr(w, http.StatusNotFound, "unknown session")
		return
	}
	var req struct{ Rows, Cols int }
	_ = json.NewDecoder(r.Body).Decode(&req)
	sess.mu.Lock()
	agent := sess.agent
	sess.mu.Unlock()
	if agent != nil {
		sess.wmu.Lock()
		_ = agent.SendJSON(proto.ShellMsg{Type: proto.ShellResize, Rows: req.Rows, Cols: req.Cols})
		sess.wmu.Unlock()
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (s *server) handleShellStop(w http.ResponseWriter, r *http.Request, sid string) {
	sess := s.shells.get(strings.Trim(sid, "/"))
	if sess == nil {
		writeErr(w, http.StatusNotFound, "unknown session")
		return
	}
	sess.mu.Lock()
	agent := sess.agent
	sess.state = "closed"
	sess.mu.Unlock()
	if agent != nil {
		sess.wmu.Lock()
		_ = agent.SendJSON(proto.ShellMsg{Type: proto.ShellBye})
		sess.wmu.Unlock()
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "stopped"})
}

func (s *server) handleShellList(w http.ResponseWriter, r *http.Request) {
	s.shells.mu.Lock()
	out := []map[string]any{}
	for sid, sess := range s.shells.sessions {
		sess.mu.Lock()
		out = append(out, map[string]any{"session": sid, "agent_id": sess.agentID, "state": sess.state})
		sess.mu.Unlock()
	}
	s.shells.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

// pumpShellAgent relays agent -> viewer.
func (s *server) pumpShellAgent(sess *shellSession, c *wsConn) {
	defer func() {
		sess.mu.Lock()
		sess.state = "closed"
		if sess.viewer != nil {
			_ = sess.viewer.Close()
		}
		sess.agent = nil
		sess.mu.Unlock()
		log.Printf("shell: agent detached session=%s", sess.info.Session)
	}()
	for {
		h, payload, err := readShellMsg(c)
		if err != nil {
			return
		}
		sess.mu.Lock()
		v := sess.viewer
		sess.mu.Unlock()
		if v != nil {
			_ = v.SendEnvelope(h, payload)
		}
		if h.Type == proto.ShellExit {
			return
		}
	}
}
