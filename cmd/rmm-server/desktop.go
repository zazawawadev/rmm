package main

// Desktop tunnel hub.
//
// Flow:
//   1. Operator POSTs /admin/api/v1/desktop/start {agent_id} -> server mints a
//      single-use ticket and enqueues a desktop_start task carrying it.
//   2. Agent fetches the task over the authenticated long-poll, dials out and
//      opens a WebSocket to /api/v1/desktop?session=..&ticket=..&sig=..
//   3. Operator opens /admin/api/v1/desktop/{session}/ws (Phase 4 console) and
//      receives frames; every input event is forwarded to the agent socket.
//
// The hub never holds a frame: it fans out the latest frame to viewers and lets
// slow viewers drop frames rather than back up the agent.

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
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

const (
	desktopTicketTTL = 60 * time.Second
	desktopIdleTO    = 30 * time.Second
	viewerQueue      = 8 // frames buffered per viewer before dropping
)

type desktopSession struct {
	mu        sync.Mutex
	info      proto.DesktopSession
	ticket    string
	ticketAt  time.Time
	agent     *wsConn // tunnel to the endpoint; nil until it dials in
	viewers   map[*wsConn]struct{}
	lastFrame []byte
	closed    bool
}

type desktopHub struct {
	mu       sync.Mutex
	sessions map[string]*desktopSession
	byTicket map[string]string // ticket -> session (single use)
	onClose  func(session, agentID string, frames uint64)
}

func newDesktopHub() *desktopHub {
	return &desktopHub{
		sessions: map[string]*desktopSession{},
		byTicket: map[string]string{},
	}
}

func randToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// create registers a pending session and returns the payload for the task.
func (h *desktopHub) create(agentID string) proto.DesktopStartPayload {
	sid := hex.EncodeToString(mustRand(16))
	ticket := randToken(32)
	exp := time.Now().Add(desktopTicketTTL)

	s := &desktopSession{
		info: proto.DesktopSession{
			Session: sid, AgentID: agentID, State: "waiting",
			CreatedAt: time.Now().Unix(),
		},
		ticket: ticket, ticketAt: exp,
		viewers: map[*wsConn]struct{}{},
	}
	h.mu.Lock()
	h.sessions[sid] = s
	h.byTicket[ticket] = sid
	h.mu.Unlock()
	return proto.DesktopStartPayload{
		Session: sid, Ticket: ticket, Expires: exp.Unix(),
		FPS: 15, Quality: 60, MaxWidth: 1600,
	}
}

func mustRand(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// redeem consumes a ticket exactly once and returns the session.
func (h *desktopHub) redeem(ticket string) *desktopSession {
	h.mu.Lock()
	sid, ok := h.byTicket[ticket]
	delete(h.byTicket, ticket) // single use regardless of outcome
	var s *desktopSession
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

// ensureTicket is constant-time compared so a timing oracle cannot guess it.
func ticketEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (h *desktopHub) get(id string) *desktopSession {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sessions[id]
}

// attachAgent binds the endpoint socket to a session and starts pumping frames.
func (h *desktopHub) attachAgent(s *desktopSession, c *wsConn) {
	s.mu.Lock()
	s.agent = c
	s.info.State = "live"
	s.mu.Unlock()
	log.Printf("desktop: agent attached session=%s", s.info.Session)

	// Tell the agent to start streaming with the negotiated config.
	c.sendJSON(proto.DesktopMsg{
		Type: proto.DesktopStart, Session: s.info.Session,
		FPS: 15, Quality: 60, MaxWidth: 1600,
	})

	go h.pumpAgent(s, c)
}

func (h *desktopHub) pumpAgent(s *desktopSession, c *wsConn) {
	defer func() {
		s.mu.Lock()
		s.info.State = "closed"
		s.info.Viewers = 0
		s.agent = nil
		closed := s.closed
		s.closed = true
		frames := s.info.Frames
		for v := range s.viewers {
			v.close()
		}
		s.viewers = map[*wsConn]struct{}{}
		s.mu.Unlock()
		log.Printf("desktop: agent detached session=%s frames=%d", s.info.Session, frames)
		if !closed && h.onClose != nil {
			h.onClose(s.info.Session, s.info.AgentID, frames)
		}
	}()

	for {
		hdr, payload, err := c.readMsg()
		if err != nil {
			return
		}
		switch hdr.Type {
		case proto.DesktopHello:
			s.mu.Lock()
			s.info.Width, s.info.Height = hdr.Width, hdr.Height
			s.mu.Unlock()
			s.broadcast(hdr, nil)

		case proto.DesktopFrame:
			s.mu.Lock()
			s.info.LastSeq = hdr.Seq
			s.info.Frames++
			s.info.Width, s.info.Height = hdr.Width, hdr.Height
			s.lastFrame = payload
			s.mu.Unlock()
			s.broadcast(hdr, payload)

		case proto.DesktopCursor, proto.DesktopClipboard:
			s.broadcast(hdr, payload)

		case proto.DesktopPing:
			c.sendJSON(proto.DesktopMsg{Type: proto.DesktopPong})

		case proto.DesktopBye:
			return
		}
	}
}

// broadcast fans a message out to viewers, dropping it for anyone too slow.
func (s *desktopSession) broadcast(hdr proto.DesktopMsg, payload []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for v := range s.viewers {
		if !v.trySend(hdr, payload) {
			// Viewer fell behind: drop this frame for it, keep streaming.
			continue
		}
	}
}

// attachViewer registers an operator socket and replays the last full frame so
// they do not stare at a blank screen until the next keyframe.
func (h *desktopHub) attachViewer(s *desktopSession, c *wsConn) {
	s.mu.Lock()
	if s.closed || s.agent == nil {
		s.mu.Unlock()
		c.sendJSON(proto.DesktopMsg{Type: proto.DesktopBye, Text: "session not live"})
		c.close()
		return
	}
	s.viewers[c] = struct{}{}
	s.info.Viewers = len(s.viewers)
	last, info := s.lastFrame, s.info
	s.mu.Unlock()

	_ = c.sendJSON(proto.DesktopMsg{
		Type: proto.DesktopHello, Session: info.Session,
		Width: info.Width, Height: info.Height,
	})
	if last != nil {
		c.trySend(proto.DesktopMsg{
			Type: proto.DesktopFrame, Seq: info.LastSeq,
			Width: info.Width, Height: info.Height, Codec: "jpeg",
		}, last)
	}

	// Viewer -> agent: input, config, clipboard, stop.
	for {
		hdr, _, err := c.readMsg()
		if err != nil {
			break
		}
		switch hdr.Type {
		case proto.DesktopInput, proto.DesktopConfig, proto.DesktopClipboard, proto.DesktopStop:
			s.mu.Lock()
			ag := s.agent
			s.mu.Unlock()
			if ag != nil {
				ag.sendJSON(hdr)
			}
			if hdr.Type == proto.DesktopStop {
				goto done
			}
		case proto.DesktopPing:
			c.sendJSON(proto.DesktopMsg{Type: proto.DesktopPong})
		}
	}
done:
	s.mu.Lock()
	delete(s.viewers, c)
	s.info.Viewers = len(s.viewers)
	s.mu.Unlock()
	c.close()
}

// handleAgentDesktop upgrades the outbound agent connection.
// Auth: session + ticket (single use), NOT the HMAC header, because WebSocket
// dialogs cannot carry per-request signatures on every frame. The ticket only
// exists inside a task that was itself HMAC-authenticated.
func (s *server) handleAgentDesktop(w http.ResponseWriter, r *http.Request) {
	sid := r.URL.Query().Get("session")
	ticket := r.URL.Query().Get("ticket")
	if sid == "" || ticket == "" {
		http.Error(w, "missing session/ticket", http.StatusBadRequest)
		return
	}
	if s.desktop == nil {
		http.Error(w, "desktop disabled", http.StatusServiceUnavailable)
		return
	}
	sess := s.desktop.redeem(ticket)
	if sess == nil || sess.info.Session != sid || !ticketEqual(sess.ticket, ticket) {
		log.Printf("desktop: bad/reused ticket for session=%s", sid)
		http.Error(w, "bad ticket", http.StatusUnauthorized)
		return
	}
	c, err := upgradeWS(w, r)
	if err != nil {
		log.Printf("desktop: upgrade failed: %v", err)
		return
	}
	s.desktop.attachAgent(sess, c)
}

// handleOperatorDesktop upgrades the console connection.
func (s *server) handleOperatorDesktop(w http.ResponseWriter, r *http.Request) {
	sid := r.URL.Query().Get("session")
	sess := s.desktop.get(sid)
	if sess == nil {
		http.Error(w, "unknown session", http.StatusNotFound)
		return
	}
	x, err := upgradeWS(w, r)
	if err != nil {
		return
	}
	s.desktop.attachViewer(sess, x)
}

// handleDesktopStart is the operator entry point: mint ticket + enqueue task.
func (s *server) handleDesktopStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var req struct {
		AgentID string `json:"agent_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.AgentID == "" {
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	if _, _, ok := s.st.Agent(r.Context(), req.AgentID); !ok {
		writeErr(w, http.StatusNotFound, "unknown agent")
		return
	}
	p := s.desktop.create(req.AgentID)
	body, _ := json.Marshal(p)
	id := newID()
	_ = s.st.EnqueueTask(r.Context(), store.Task{ID: id, AgentID: req.AgentID, Kind: "desktop_start", Payload: body, Created: time.Now()})
	s.wake(req.AgentID)
	if s.notifier != nil {
		_ = s.notifier.NotifyTask(r.Context(), req.AgentID)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"session": p.Session, "task_id": id,
		"ws": "/admin/api/v1/desktop/" + p.Session + "/ws",
	})
}

// handleDesktopSessionRoute dispatches /admin/api/v1/desktop/{session}[/ws].
func (s *server) handleDesktopSessionRoute(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/admin/api/v1/desktop/")
	if rest == "" {
		s.handleDesktopList(w, r)
		return
	}
	if strings.HasSuffix(rest, "/view") {
		s.handleDesktopViewer(w, r)
		return
	}
	if strings.HasSuffix(rest, "/ws") {
		// The session is in the PATH here, not the query string: rewrite it so
		// handleOperatorDesktop can stay query-based for simplicity.
		q := r.URL.Query()
		q.Set("session", strings.TrimSuffix(rest, "/ws"))
		r.URL.RawQuery = q.Encode()
		s.handleOperatorDesktop(w, r)
		return
	}
	sess := s.desktop.get(strings.Trim(rest, "/"))
	if sess == nil {
		writeErr(w, http.StatusNotFound, "unknown session")
		return
	}
	sess.mu.Lock()
	info := sess.info
	sess.mu.Unlock()
	writeJSON(w, http.StatusOK, info)
}

func (s *server) handleDesktopList(w http.ResponseWriter, r *http.Request) {
	s.desktop.mu.Lock()
	out := make([]proto.DesktopSession, 0, len(s.desktop.sessions))
	for _, sess := range s.desktop.sessions {
		sess.mu.Lock()
		out = append(out, sess.info)
		sess.mu.Unlock()
	}
	s.desktop.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

// reapSessions closes sessions whose agent never showed up (ticket expired) so
// the map does not grow unbounded.
func (h *desktopHub) reaper() {
	t := time.NewTicker(desktopIdleTO)
	defer t.Stop()
	for range t.C {
		h.mu.Lock()
		for sid, s := range h.sessions {
			s.mu.Lock()
			stale := s.agent == nil && time.Since(s.ticketAt) > 0 && s.info.State == "waiting"
			s.mu.Unlock()
			if stale {
				delete(h.sessions, sid)
			}
		}
		h.mu.Unlock()
	}
}
