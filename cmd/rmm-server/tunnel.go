package main

// Server-side network tunnel hub: SOCKS5 and port forwarding.
//
// Flow (mirrors the desktop hub):
//   1. Operator POSTs /admin/api/v1/tunnel/start {agent_id, mode, target}.
//      Server mints a single-use ticket, enqueues a `tunnel_start` task, and
//      if the mode is portfwd, opens a local listener that will relay to the
//      agent.
//   2. Agent fetches the task, dials /api/v1/tunnel?session=..&ticket=.. .
//   3. For SOCKS5: the server runs a SOCKS5 server on a per-session port; each
//      accepted SOCKS connection requests a destination, which becomes a new
//      stream on the multiplexed socket and is dialed by the agent.
//      For portfwd: every accepted connection on the listener becomes a stream
//      to the fixed target.
//
// One WebSocket multiplexes all streams by a uint32 id.

import (
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"rmm/internal/proto"
	"rmm/internal/store"
)

const (
	tunnelTicketTTL = 60 * time.Second
	tunnelMaxStreams = 2048
)

type tunnelSession struct {
	mu       sync.Mutex
	info     proto.TunnelSession
	ticket   string
	ticketAt time.Time
	target   string // portfwd fixed destination
	agent    *wsConn
	streams  map[uint32]*srvStream
	nextID   uint32
	closed   bool
	wmu      sync.Mutex // serialises agent-socket writes
}

type srvStream struct {
	id    uint32
	conn  net.Conn        // the operator-side connection
	ready chan struct{}   // closed when the agent replies TunOpened
	once  sync.Once
}

type tunnelHub struct {
	mu       sync.Mutex
	sessions map[string]*tunnelSession
	byTicket map[string]string
	listen   map[string]net.Listener // session -> local listener (portfwd)
}

func newTunnelHub() *tunnelHub {
	return &tunnelHub{
		sessions: map[string]*tunnelSession{},
		byTicket: map[string]string{},
		listen:   map[string]net.Listener{},
	}
}

func (h *tunnelHub) create(agentID, mode, target string) (proto.TunnelStartPayload, string, error) {
	sid := hex.EncodeToString(mustRand(16))
	ticket := randToken(32)
	exp := time.Now().Add(tunnelTicketTTL)

	s := &tunnelSession{
		info: proto.TunnelSession{
			Session: sid, AgentID: agentID, Mode: mode, State: "waiting",
			CreatedAt: time.Now().Unix(),
		},
		ticket: ticket, ticketAt: exp,
		streams: map[uint32]*srvStream{},
	}
	h.mu.Lock()
	h.sessions[sid] = s
	h.byTicket[ticket] = sid
	h.mu.Unlock()

	// Open the operator-facing listener now, before the agent even connects, so
	// the console can hand the operator a ready endpoint and the agent has no
	// say in the bind address.
	switch mode {
	case "portfwd":
		s.target = target
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return proto.TunnelStartPayload{}, "", err
		}
		h.mu.Lock()
		h.listen[sid] = ln
		h.mu.Unlock()
		go h.acceptPortfwd(s, ln)
	case "socks5":
		if _, err := h.startSOCKSListener(s); err != nil {
			return proto.TunnelStartPayload{}, "", err
		}
	}
	return proto.TunnelStartPayload{
		Session: sid, Ticket: ticket, Expires: exp.Unix(),
		Mode: mode, Target: target,
	}, sid, nil
}

// LocalAddr reports the operator-side listen address for a session.
func (h *tunnelHub) LocalAddr(sid string) string {
	h.mu.Lock()
	ln := h.listen[sid]
	h.mu.Unlock()
	if ln == nil {
		return ""
	}
	return ln.Addr().String()
}

// redeem consumes a ticket exactly once.
func (h *tunnelHub) redeem(ticket string) *tunnelSession {
	h.mu.Lock()
	sid, ok := h.byTicket[ticket]
	delete(h.byTicket, ticket)
	var s *tunnelSession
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

func tunnelTicketEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ---- HTTP entry points ----------------------------------------------------

// handleTunnelStart: POST /admin/api/v1/tunnel/start {agent_id, mode, target}
func (s *server) handleTunnelStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var req struct {
		AgentID string `json:"agent_id"`
		Mode    string `json:"mode"`
		Target  string `json:"target"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	if req.Mode != "socks5" && req.Mode != "portfwd" {
		writeErr(w, http.StatusBadRequest, "mode must be socks5 or portfwd")
		return
	}
	if req.Mode == "portfwd" && req.Target == "" {
		writeErr(w, http.StatusBadRequest, "portfwd requires target host:port")
		return
	}
	if _, _, ok := s.st.Agent(r.Context(), req.AgentID); !ok {
		writeErr(w, http.StatusNotFound, "unknown agent")
		return
	}
	payload, sid, err := s.tunnels.create(req.AgentID, req.Mode, req.Target)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	body, _ := json.Marshal(payload)
	id := newID()
	if err := s.st.EnqueueTask(r.Context(), store.Task{
		ID: id, AgentID: req.AgentID, Kind: "tunnel_start",
		Payload: body, Created: time.Now(),
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.wake(req.AgentID)
	if s.notifier != nil {
		_ = s.notifier.NotifyTask(r.Context(), req.AgentID)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"session": sid, "task_id": id, "mode": req.Mode,
		"local": s.tunnels.LocalAddr(sid),
	})
}

// handleAgentTunnel: GET /api/v1/tunnel?session=..&ticket=.. (WebSocket upgrade).
func (s *server) handleAgentTunnel(w http.ResponseWriter, r *http.Request) {
	ticket := r.URL.Query().Get("ticket")
	sess := s.tunnels.redeem(ticket)
	if sess == nil {
		http.Error(w, "bad or expired ticket", http.StatusForbidden)
		return
	}
	if got := r.URL.Query().Get("session"); got != "" && got != sess.info.Session {
		http.Error(w, "session mismatch", http.StatusForbidden)
		return
	}
	wc, err := upgradeWS(w, r)
	if err != nil {
		return
	}
	sess.mu.Lock()
	sess.agent = wc
	sess.info.State = "live"
	sess.mu.Unlock()
	log.Printf("tunnel: agent attached session=%s mode=%s", sess.info.Session, sess.info.Mode)

	go s.pumpTunnelAgent(sess, wc)
}

// handleTunnelList: GET /admin/api/v1/tunnel/  -> active sessions.
func (s *server) handleTunnelList(w http.ResponseWriter, r *http.Request) {
	s.tunnels.mu.Lock()
	out := make([]proto.TunnelSession, 0, len(s.tunnels.sessions))
	for _, t := range s.tunnels.sessions {
		t.mu.Lock()
		info := t.info
		t.mu.Unlock()
		info.State = t.state()
		out = append(out, info)
	}
	s.tunnels.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

func (t *tunnelSession) state() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.info.State
}

// ---- agent pump -----------------------------------------------------------

func (s *server) pumpTunnelAgent(t *tunnelSession, c *wsConn) {
	defer func() {
		t.mu.Lock()
		t.info.State = "closed"
		t.closed = true
		for _, st := range t.streams {
			_ = st.conn.Close()
		}
		t.streams = map[uint32]*srvStream{}
		t.mu.Unlock()
		s.tunnels.mu.Lock()
		if ln := s.tunnels.listen[t.info.Session]; ln != nil {
			_ = ln.Close()
			delete(s.tunnels.listen, t.info.Session)
		}
		delete(s.tunnels.sessions, t.info.Session)
		s.tunnels.mu.Unlock()
		log.Printf("tunnel: agent detached session=%s", t.info.Session)
	}()

	for {
		hdr, payload, err := c.readTunnelMsg()
		if err != nil {
			return
		}
		switch hdr.Type {
		case proto.TunHello:
			// capabilities only; nothing to do.
		case proto.TunOpened:
			// Stream is live; unblock the operator->agent pump.
			t.mu.Lock()
			if st := t.streams[hdr.Stream]; st != nil {
				st.once.Do(func() { close(st.ready) })
			}
			t.mu.Unlock()
		case proto.TunData:
			t.mu.Lock()
			st := t.streams[hdr.Stream]
			t.mu.Unlock()
			if st != nil && len(payload) > 0 {
				if _, werr := st.conn.Write(payload); werr != nil {
					t.closeStream(hdr.Stream)
				}
			}
		case proto.TunClose:
			t.closeStream(hdr.Stream)
		case proto.TunError:
			// Unblock the pending pump so it exits instead of waiting 10s.
			t.mu.Lock()
			if st := t.streams[hdr.Stream]; st != nil {
				st.once.Do(func() { close(st.ready) })
			}
			t.mu.Unlock()
			t.closeStream(hdr.Stream)
		case proto.TunPing:
			t.wmu.Lock()
			_ = c.SendJSON(proto.TunnelMsg{Type: proto.TunPong})
			t.wmu.Unlock()
		case proto.TunBye:
			return
		}
	}
}

// openStream allocates a stream id, registers the operator-side conn, and asks
// the agent to dial dest.
func (t *tunnelSession) openStream(conn net.Conn, dest string) (uint32, error) {
	t.mu.Lock()
	if t.agent == nil || t.closed {
		t.mu.Unlock()
		return 0, fmt.Errorf("no agent attached")
	}
	if len(t.streams) >= tunnelMaxStreams {
		t.mu.Unlock()
		return 0, fmt.Errorf("too many streams")
	}
	id := t.nextID
	t.nextID++
	st := &srvStream{id: id, conn: conn, ready: make(chan struct{})}
	t.streams[id] = st
	t.info.Streams++
	agent := t.agent
	t.mu.Unlock()

	t.wmu.Lock()
	err := agent.SendJSON(proto.TunnelMsg{
		Type: proto.TunOpen, Stream: id, Dest: dest,
	})
	t.wmu.Unlock()
	if err != nil {
		t.closeStream(id)
		return 0, err
	}
	// Pump operator -> agent, but only AFTER the agent confirms the target is
	// dialed (TunOpened). Otherwise the first bytes (a SOCKS-replied client's
	// request, a local listener's first read) race ahead of the agent's stream
	// registration and are dropped.
	go func() {
		select {
		case <-st.ready:
		case <-time.After(10 * time.Second):
			t.closeStream(id)
			return
		}
		buf := make([]byte, 32<<10)
		for {
			n, rerr := conn.Read(buf)
			if n > 0 {
				t.wmu.Lock()
				werr := agent.SendEnvelope(proto.TunnelMsg{Type: proto.TunData, Stream: id}, buf[:n])
				t.wmu.Unlock()
				if werr != nil {
					break
				}
				t.mu.Lock()
				t.info.BytesIn += uint64(n)
				t.mu.Unlock()
			}
			if rerr != nil {
				break
			}
		}
		t.wmu.Lock()
		_ = agent.SendJSON(proto.TunnelMsg{Type: proto.TunClose, Stream: id})
		t.wmu.Unlock()
		t.closeStream(id)
	}()
	return id, nil
}

func (t *tunnelSession) closeStream(id uint32) {
	t.mu.Lock()
	st := t.streams[id]
	delete(t.streams, id)
	t.mu.Unlock()
	if st != nil {
		_ = st.conn.Close()
	}
}

// ---- portfwd listener -----------------------------------------------------

func (h *tunnelHub) acceptPortfwd(s *tunnelSession, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			s.mu.Lock()
			target := s.target
			s.mu.Unlock()
			if _, err := s.openStream(c, target); err != nil {
				_ = c.Close()
			}
		}(c)
	}
}

// ---- SOCKS5 ---------------------------------------------------------------

// serveSOCKS5 accepts one SOCKS5 client on conn and tunnels its requested
// destination as a new stream. This is a minimal SOCKS5 (no auth, CONNECT only),
// which is all an operator's browser/curl needs.
func (t *tunnelSession) serveSOCKS5(conn net.Conn) {
	// NOTE: no defer conn.Close() here — ownership transfers to the stream on
	// success; the stream's closeStream closes it. Closing here would reset the
	// connection the instant the handshake returned.
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	dest, err := socks5Handshake(conn)
	if err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if _, err := t.openStream(conn, dest); err != nil {
		socks5Reply(conn, 0x01) // general failure
		_ = conn.Close()
		return
	}
	socks5Reply(conn, 0x00) // success
}

func socks5Handshake(c net.Conn) (string, error) {
	// Greeting: VER NMETHODS METHODS...
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return "", err
	}
	if hdr[0] != 0x05 {
		return "", fmt.Errorf("not socks5")
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", err
	}
	// No auth required.
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return "", err
	}
	// Request: VER CMD RSV ATYP DST.ADDR DST.PORT
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return "", err
	}
	if req[1] != 0x01 { // CONNECT only
		socks5Reply(c, 0x07) // command not supported
		return "", fmt.Errorf("only CONNECT supported")
	}
	var host string
	switch req[3] {
	case 0x01: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case 0x03: // domain
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return "", err
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(c, b); err != nil {
			return "", err
		}
		host = string(b)
	case 0x04: // IPv6
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	default:
		socks5Reply(c, 0x08) // address type not supported
		return "", fmt.Errorf("bad atyp")
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(c, pb); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(pb)
	// Do NOT reply success here: the caller opens the stream first, then replies
	// 0x00 on success or 0x01 on failure. Replying before the agent has dialed
	// would claim a connection that may not exist.
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func socks5Reply(c net.Conn, code byte) {
	// VER REP RSV ATYP BND.ADDR BND.PORT
	_, _ = c.Write([]byte{0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

// startSOCKSListener opens a local SOCKS5 listener bound to 127.0.0.1:0 for the
// session (SOCKS is operator-facing: they point a browser at it).
func (h *tunnelHub) startSOCKSListener(s *tunnelSession) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	h.mu.Lock()
	h.listen[s.info.Session] = ln
	h.mu.Unlock()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serveSOCKS5(c)
		}
	}()
	return ln.Addr().String(), nil
}
