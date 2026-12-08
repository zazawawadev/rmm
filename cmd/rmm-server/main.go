// Command rmm-server is the Phase 1 C2 API: enroll, heartbeat, long-poll tasks,
// results and update manifest. Postgres replaces store.Memory in Phase 2.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/curve25519"

	"rmm/internal/proto"
	"rmm/internal/rmmauth"
	"rmm/internal/store"
	"rmm/internal/store/postgres"
)

type server struct {
	st         store.Store
	tokenPub   ed25519.PublicKey
	updatePub  ed25519.PublicKey
	releaseKey ed25519.PrivateKey // signs update manifests (D16)
	updates    *updateCatalog
	notifier   postgres.Notifier // nil = single-process (in-memory wake only)

	mu     sync.Mutex
	seen   map[string]time.Time // agentID|nonce -> when seen (replay defence)
	notify map[string]chan struct{}

	desktop *desktopHub
	tunnels *tunnelHub
	shells  *shellHub

	console         *console      // Phase 4 operator console (D12)
	alertOfflineMin int           // minutes before an agent is flagged offline

	// tokenKey is the enrol-token ISSUER key. Nil unless -token-priv was given,
	// because D5 says it should stay offline. Non-nil enables console minting.
	tokenKey ed25519.PrivateKey
}

func newServer(st store.Store, tokenPub, updatePub ed25519.PublicKey, n postgres.Notifier) *server {
	s := &server{
		st: st, tokenPub: tokenPub, updatePub: updatePub, notifier: n,
		updates: newUpdateCatalog(),
		seen:    map[string]time.Time{},
		notify:  map[string]chan struct{}{},
		desktop: newDesktopHub(),
		tunnels: newTunnelHub(),
		shells:  newShellHub(),
	}
	go s.desktop.reaper()
	go s.tunnels.reaper()
	go s.shells.reaper()
	if n != nil {
		// Wake any long-poll on ANY instance when a task is queued.
		go n.Subscribe(context.Background(), s.wake)
	}
	return s
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, proto.ErrorResponse{Error: msg})
}

// waitChan returns (creating if needed) the wake-up channel for an agent.
func (s *server) waitChan(agentID string) chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.notify[agentID]
	if !ok {
		ch = make(chan struct{}, 1)
		s.notify[agentID] = ch
	}
	return ch
}

// wake tells a held long-poll that a task is available.
func (s *server) wake(agentID string) {
	ch := s.waitChan(agentID)
	select {
	case ch <- struct{}{}:
	default:
	}
}

// recordTS is replay defence. The key is the agent plus the request nonce, which
// is unique per request, so an agent legitimately issuing two identical requests
// (or two agent processes sharing a device) never collide.
func (s *server) recordTS(agentID, nonce string) error {
	k := agentID + "|" + nonce
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for kk, t := range s.seen {
		if now.Sub(t) > rmcauth.MaxSkew {
			delete(s.seen, kk)
		}
	}
	if t, ok := s.seen[k]; ok && now.Sub(t) <= rmcauth.MaxSkew {
		return rmcauth.ErrBadHMAC
	}
	s.seen[k] = now
	return nil
}

// ---- /api/v1/enroll -------------------------------------------------------

func (s *server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var req proto.EnrollRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	claims, err := rmcauth.ParseToken(s.tokenPub, req.Token, time.Now())
	if err != nil {
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	if len(req.DevicePubKey) != 32 {
		writeErr(w, http.StatusBadRequest, "device_pub_x25519 must be 32 bytes")
		return
	}
	hash := rmcauth.NonceHash(claims.Nonce)
	// Seat = fingerprint of the device key, so one device cannot double-enroll
	// with the same token while other devices still can (up to MaxDevices).
	seat := rmcauth.NonceHash(req.DevicePubKey)
	// The token is already signature-verified above, so the store adopts its
	// policy on first use and only tracks seat consumption.
	if err := s.st.UseToken(r.Context(), hash, seat, store.Token{
		NonceHash: hash, OrgID: claims.OrgID,
		ExpiresAt: time.Unix(claims.ExpiresAt, 0), MaxDevices: claims.MaxDevices,
	}); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}

	// Server ephemeral X25519 key for this enroll exchange.
	srvPriv := make([]byte, 32)
	if _, err := rand.Read(srvPriv); err != nil {
		writeErr(w, http.StatusInternalServerError, "rng")
		return
	}
	srvPub, err := curve25519.X25519(srvPriv, curve25519.Basepoint)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "x25519")
		return
	}
	// Derive the shared key and prove it works. The server does NOT persist the
	// HMAC key — it can be re-derived on demand only while srvPriv is held. For
	// Phase 1 we hand the agent its agent ID and let the agent derive locally;
	// the server keeps the derived key in the agent record for convenience.
	shared, err := rmcauth.SharedSecret(srvPriv, req.DevicePubKey)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad device key")
		return
	}
	key, err := rmcauth.DeriveHMACKey(shared)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "hkdf")
		return
	}

	agentID := newID()

	a := store.Agent{
		ID: agentID, OrgID: claims.OrgID, PubKey: req.DevicePubKey,
		Hostname: req.Hostname, OS: req.OS, Arch: req.Arch,
		Version: req.AgentVersion, EnrolledAt: time.Now(), LastSeen: time.Now(),
		HeartbeatSec: 30, PollSec: 5,
	}
	if err := s.st.CreateAgent(r.Context(), a, key); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	log.Printf("enroll: agent=%s org=%s host=%s os=%s/%s", agentID, claims.OrgID, req.Hostname, req.OS, req.Arch)
	writeJSON(w, http.StatusOK, proto.EnrollResponse{AgentID: agentID, ServerPubKey: srvPub})
}

// ---- authenticated agent requests ----------------------------------------

// requireAgent validates the HMAC, timestamp and replay state for a request.
// body must be the exact bytes read from the wire.
func (s *server) requireAgent(w http.ResponseWriter, r *http.Request, body []byte) (store.Agent, bool) {
	agentID, sig, err := rmcauth.ParseAuthHeader(r.Header.Get(proto.HeaderAuth))
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "bad auth header")
		return store.Agent{}, false
	}
	ts, ok := parseInt64(r.Header.Get(proto.HeaderTS))
	if !ok {
		writeErr(w, http.StatusUnauthorized, "bad timestamp")
		return store.Agent{}, false
	}
	if err := rmcauth.CheckSkew(ts, time.Now()); err != nil {
		writeErr(w, http.StatusUnauthorized, "clock skew")
		return store.Agent{}, false
	}
	a, key, ok := s.st.Agent(r.Context(), agentID)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unknown agent")
		return store.Agent{}, false
	}
	if len(key) == 0 {
		writeErr(w, http.StatusUnauthorized, "no session key")
		return store.Agent{}, false
	}
	nonce := r.Header.Get(proto.HeaderNonce)
	if nonce == "" {
		writeErr(w, http.StatusUnauthorized, "missing nonce")
		return store.Agent{}, false
	}
	if err := rmcauth.VerifyRequest(key, r.Method, r.URL.Path, body, ts, nonce, sig); err != nil {
		writeErr(w, http.StatusUnauthorized, "bad signature")
		return store.Agent{}, false
	}
	if err := s.recordTS(agentID, nonce); err != nil {
		writeErr(w, http.StatusConflict, "replay")
		return store.Agent{}, false
	}
	return a, true
}

func (s *server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	body := readAll(r)
	a, ok := s.requireAgent(w, r, body)
	if !ok {
		return
	}
	var hb proto.HeartbeatRequest
	if err := json.Unmarshal(body, &hb); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	a.LastSeen = time.Now()
	if hb.Hostname != "" {
		a.Hostname = hb.Hostname
	}
	a.OS, a.Arch, a.Version = hb.OS, hb.Arch, hb.AgentVersion
	a.User, a.PublicIP, a.UptimeSec = hb.User, hb.PublicIP, hb.UptimeSec
	_ = s.st.UpdateAgent(r.Context(), a)
	writeJSON(w, http.StatusOK, proto.HeartbeatResponse{HeartbeatSec: a.HeartbeatSec, PollSec: a.PollSec})
}

func (s *server) handleTasks(w http.ResponseWriter, r *http.Request) {
	body := readAll(r)
	a, ok := s.requireAgent(w, r, body)
	if !ok {
		return
	}
	wait := 5 * time.Second
	if v := r.URL.Query().Get("wait"); v != "" {
		if v == "0" {
			wait = 0
		}
	}
	// Fast path: something already queued.
	if t, ok := s.st.NextTask(r.Context(), a.ID); ok {
		log.Printf("poll: serving task %s to agent %s", t.ID, a.ID)
		writeJSON(w, http.StatusOK, toProtoTask(t))
		return
	}
	log.Printf("poll: agent %s has no task queued", a.ID)
	if wait <= 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	ch := s.waitChan(a.ID)
	select {
	case <-ch:
		if t, ok := s.st.NextTask(r.Context(), a.ID); ok {
			writeJSON(w, http.StatusOK, toProtoTask(t))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case <-time.After(wait):
		w.WriteHeader(http.StatusNoContent)
	case <-r.Context().Done():
		return
	}
}

func (s *server) handleResult(w http.ResponseWriter, r *http.Request) {
	body := readAll(r)
	if _, ok := s.requireAgent(w, r, body); !ok {
		return
	}
	taskID := strings.TrimPrefix(r.URL.Path, "/api/v1/tasks/")
	taskID = strings.TrimSuffix(taskID, "/result")
	var res proto.TaskResult
	if err := json.Unmarshal(body, &res); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	err := s.st.CompleteTask(r.Context(), taskID, store.Result{
		TaskID: taskID, ExitCode: res.ExitCode, Stdout: res.Stdout,
		Stderr: res.Stderr, Err: res.Error,
		DataB64: res.DataB64, DataMime: res.DataMime,
		Meta: resultMeta(res.Meta), At: time.Now(),
	})
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *server) handleUpdate(w http.ResponseWriter, r *http.Request) {
	osName := r.URL.Query().Get("os")
	arch := r.URL.Query().Get("arch")
	cur := r.URL.Query().Get("ver")

	m, ok := s.updates.lookup(osName, arch, cur)
	if !ok {
		writeJSON(w, http.StatusOK, proto.ErrorResponse{Error: "no update available"})
		return
	}
	// Sign per request (cheap: ~50µs). Keeps the private key out of any file the
	// HTTP layer can serve.
	if s.releaseKey != nil {
		m.Sig = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.releaseKey, m.SignedPayload()))
	}
	writeJSON(w, http.StatusOK, m)
}

// handleAdminResult lets the console/tests read a completed task result.
func (s *server) handleAdminResult(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/admin/api/v1/results/")
	if id == "" || id == r.URL.Path {
		writeErr(w, http.StatusBadRequest, "missing task id")
		return
	}
	res, ok := s.st.Result(r.Context(), id)
	if !ok {
		writeErr(w, http.StatusNotFound, "no result yet")
		return
	}
	out := proto.TaskResult{
		ExitCode: res.ExitCode, Stdout: res.Stdout, Stderr: res.Stderr, Error: res.Err,
		DataB64: res.DataB64, DataMime: res.DataMime,
	}
	if len(res.Meta) > 0 {
		_ = json.Unmarshal(res.Meta, &out.Meta)
	}
	writeJSON(w, http.StatusOK, out)
}

// resultMeta marshals a small map back to raw JSON for storage. Nil and empty
// maps both become nil so the column stays NULL.
func resultMeta(m map[string]any) []byte {
	if len(m) == 0 {
		return nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil
	}
	return b
}

// ---- admin (operator console calls these; auth is Phase 4) ----------------

type enqueueReq struct {
	AgentID string `json:"agent_id"`
	Kind    string `json:"kind"`
	Payload []byte `json:"payload"`
	Count   int    `json:"count"`
}

func (s *server) handleAdminTask(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		// GET = task history for the console (Sliver's `tasks` view).
		s.handleTaskHistory(w, r)
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST only")
		return
	}
	var req enqueueReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	if _, _, ok := s.st.Agent(r.Context(), req.AgentID); !ok {
		writeErr(w, http.StatusNotFound, "unknown agent")
		return
	}
	n := req.Count
	if n < 1 {
		n = 1
	}
	ids := make([]string, 0, n)
	for i := 0; i < n; i++ {
		id := newID()
		_ = s.st.EnqueueTask(r.Context(), store.Task{ID: id, AgentID: req.AgentID, Kind: req.Kind, Payload: req.Payload, Created: time.Now()})
		ids = append(ids, id)
	}
	s.wake(req.AgentID)
	if s.notifier != nil {
		_ = s.notifier.NotifyTask(r.Context(), req.AgentID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"task_ids": ids})
}

// ---- helpers --------------------------------------------------------------

// toProtoTask converts the internal store type to the wire contract. These are
// deliberately separate types: the store uses time.Time and exported internal
// field names, the wire uses unix seconds and the stable proto field names.
func toProtoTask(t store.Task) proto.Task {
	return proto.Task{
		ID: t.ID, Kind: t.Kind, Payload: t.Payload, Created: t.Created.Unix(),
	}
}

// readAll returns nil for an empty body so the digest agrees with the agent,
// which signs a nil body for bodiless requests.
func readAll(r *http.Request) []byte {
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 4096)
	for {
		n, err := r.Body.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			break
		}
	}
	if len(buf) == 0 {
		return nil
	}
	return buf
}

func parseInt64(s string) (int64, bool) {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func mustB64Key(env string) []byte {
	v := os.Getenv(env)
	if v == "" {
		return nil
	}
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(b) != ed25519.PublicKeySize {
		log.Fatalf("%s must be a base64url Ed25519 public key", env)
	}
	return b
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address")
	tokenPubB64 := flag.String("token-pub", "", "base64url Ed25519 public key for enrollment tokens (or env RMM_TOKEN_PUB)")
	dsn := flag.String("dsn", "", "Postgres DSN; empty uses in-memory store (or env RMM_DSN)")
	releaseKeyFile := flag.String("release-key", "", "Ed25519 private key (base64url seed, 32 bytes) that signs update manifests (or env RMM_RELEASE_KEY)")
	updatesFile := flag.String("updates", "", "JSON update catalog (optional)")
	consolePass := flag.String("console-pass", "", "password for the operator console; empty = auth disabled (or env RMM_CONSOLE_PASS)")
	alertOffline := flag.Int("alert-offline", 10, "minutes an agent may be silent before the console flags it offline")
	artifactDirFlag := flag.String("artifact-dir", "", "directory holding installers + dist/<version>/ artifacts, served at /install/ and /dl/ (or env RMM_ARTIFACT_DIR)")
	tokenPrivFlag := flag.String("token-priv", "", "base64url Ed25519 seed enabling in-console enrol-token minting; leave empty to keep the issuer key OFFLINE (D5) (or env RMM_TOKEN_PRIV)")
	flag.Parse()

	var tokenPub ed25519.PublicKey
	if *tokenPubB64 != "" {
		b, err := base64.RawURLEncoding.DecodeString(*tokenPubB64)
		if err != nil || len(b) != ed25519.PublicKeySize {
			log.Fatal("bad -token-pub")
		}
		tokenPub = b
	} else if b := mustB64Key("RMM_TOKEN_PUB"); b != nil {
		tokenPub = b
	} else {
		log.Fatal("need -token-pub or RMM_TOKEN_PUB (see tools/rmm-token.py pubkey)")
	}

	dsnVal := *dsn
	if dsnVal == "" {
		dsnVal = os.Getenv("RMM_DSN")
	}
	var st store.Store
	var notifier postgres.Notifier
	if dsnVal != "" {
		pg, err := postgres.Open(context.Background(), dsnVal)
		if err != nil {
			log.Fatalf("postgres: %v", err)
		}
		defer pg.Close()
		st = pg
		notifier = postgres.NewNotifier(pg.Pool(), dsnVal)
		log.Printf("store: postgres (notify enabled)")
	} else {
		st = store.NewMemory()
		log.Printf("store: in-memory (data lost on restart — set -dsn for persistence)")
	}
	s := newServer(st, tokenPub, nil, notifier)

	// Phase 4 operator console (D12). Password opt-in so e2e curl scripts keep
	// working unauthenticated; empty = middleware is a pass-through.
	pass := *consolePass
	if pass == "" {
		pass = os.Getenv("RMM_CONSOLE_PASS")
	}
	s.console = newConsole(pass)
	s.alertOfflineMin = *alertOffline
	if s.alertOfflineMin <= 0 {
		s.alertOfflineMin = 10
	}

	// Release signing key (D16). Absent = updates disabled rather than unsigned.
	keyStr := *releaseKeyFile
	if keyStr == "" {
		keyStr = os.Getenv("RMM_RELEASE_KEY")
	}
	if keyStr != "" {
		seed, err := base64.RawURLEncoding.DecodeString(keyStr)
		if err != nil || len(seed) != ed25519.SeedSize {
			log.Fatal("-release-key must be a base64url 32-byte Ed25519 seed")
		}
		s.releaseKey = ed25519.NewKeyFromSeed(seed)
		log.Printf("update manifests: signing enabled")
	} else {
		log.Printf("update manifests: DISABLED (no -release-key)")
	}
	if *updatesFile != "" {
		if err := s.updates.load(*updatesFile); err != nil {
			log.Fatalf("updates catalog: %v", err)
		}
		log.Printf("updates: catalog %s loaded", *updatesFile)
	}

	// Installer/artifact delivery. Disabled unless a directory is given, so a
	// plain `rmm-server` behaves exactly as before.
	artifactDir = *artifactDirFlag
	if artifactDir == "" {
		artifactDir = os.Getenv("RMM_ARTIFACT_DIR")
	}
	if artifactDir != "" {
		if st, err := os.Stat(artifactDir); err != nil || !st.IsDir() {
			log.Fatalf("artifact-dir %q is not a directory", artifactDir)
		}
		log.Printf("delivery: /install/ and /dl/ served from %s (base %s)", artifactDir, "")
	} else {
		log.Printf("delivery: DISABLED (set -artifact-dir to serve /install/ and /dl/)")
	}

	// Enrolment-token minting. D5 says the issuer key stays offline, so this is
	// opt-in: without -token-priv the console shows the exact CLI command to
	// run on an air-gapped host instead of minting in-process.
	tokenPrivStr := *tokenPrivFlag
	if tokenPrivStr == "" {
		tokenPrivStr = os.Getenv("RMM_TOKEN_PRIV")
	}
	if tokenPrivStr != "" {
		seed, err := base64.RawURLEncoding.DecodeString(tokenPrivStr)
		if err != nil || len(seed) != ed25519.SeedSize {
			log.Fatal("-token-priv must be a base64url 32-byte Ed25519 seed")
		}
		s.tokenKey = ed25519.NewKeyFromSeed(seed)
		log.Printf("tokens: in-console minting ENABLED (issuer key is on this host — D5 deviation)")
	} else {
		log.Printf("tokens: in-console minting disabled; console will show the offline issue command (D5 preserved)")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/enroll", s.handleEnroll)
	mux.HandleFunc("/api/v1/heartbeat", s.handleHeartbeat)
	mux.HandleFunc("/api/v1/tasks", s.handleTasks)
	mux.HandleFunc("/api/v1/tasks/", s.handleResult)
	mux.HandleFunc("/api/v1/update", s.handleUpdate)
	mux.HandleFunc("/admin/api/v1/tasks", s.handleAdminTask)
	mux.HandleFunc("/admin/api/v1/results/", s.handleAdminResult)
	mux.HandleFunc("/admin/api/v1/agents/meta", s.handleAgentMeta)
	// Enrol-token minting for the console (D5-aware: offline by default).
	mux.HandleFunc("/admin/api/v1/token", s.console.middleware(http.HandlerFunc(s.handleToken)).ServeHTTP)
	mux.HandleFunc("/api/v1/desktop", s.handleAgentDesktop)
	mux.HandleFunc("/admin/api/v1/desktop/start", s.handleDesktopStart)
	mux.HandleFunc("/admin/api/v1/desktop/", s.handleDesktopSessionRoute)
	mux.HandleFunc("/api/v1/tunnel", s.handleAgentTunnel)
	mux.HandleFunc("/admin/api/v1/tunnel/start", s.handleTunnelStart)
	mux.HandleFunc("/admin/api/v1/tunnel", s.handleTunnelList)
	mux.HandleFunc("/admin/api/v1/tunnel/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/stop") {
			s.handleTunnelStop(w, r)
			return
		}
		s.handleTunnelList(w, r)
	})
	mux.HandleFunc("/api/v1/shell", s.handleAgentShell)
	mux.HandleFunc("/admin/api/v1/shell/start", s.handleShellStart)
	mux.HandleFunc("/admin/api/v1/shell", s.handleShellList)
	mux.HandleFunc("/admin/api/v1/shell/", s.handleShellSessionRoute)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })

	// Installer + artifact delivery (Phases A/B). Public by design: a machine
	// being enrolled has no credential yet. Rate limited because these are the
	// only unauthenticated endpoints and sit behind the tunnel.
	//   manifests: cheap, polled -> generous
	//   downloads: multi-MB     -> tight
	installLimiter := newLimiter(60, 1)   // 60 burst, 1 req/s sustained
	downloadLimiter := newLimiter(10, 0.2) // 10 burst, 1 per 5s sustained
	mux.HandleFunc("/install/", limitByPathClass(installLimiter, "install", s.handleInstall))
	mux.HandleFunc("/dl/", limitByPathClass(downloadLimiter, "dl", s.handleDownload))

	// Phase 4 console routes. The middleware is a pass-through when no
	// password is configured, so existing e2e curl flows stay untouched.
	mux.Handle("/admin", http.RedirectHandler("/admin/", http.StatusSeeOther))
	mux.Handle("/admin/", s.console.middleware(http.HandlerFunc(s.handleFleet)))
	mux.HandleFunc("/admin/login", s.console.handleLogin)
	mux.HandleFunc("/admin/logout", s.console.handleLogout)
	mux.HandleFunc("/admin/action", s.handleAction)
	mux.HandleFunc("/admin/static/", s.handleStatic)

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("rmm-server listening on %s (proto=%s)", ln.Addr(), proto.Version)
	log.Fatal(srv.Serve(ln))
}
