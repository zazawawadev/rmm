# Phase 0 — Decision Record (ADR-lite)

Status: **SETTLED 2026-12-06**. Any change here is a documented revision, not a chat decision.

## The 17 decisions

| # | Topic | Decision |
|---|---|---|
| D1 | Agent language | Go 1.22+ |
| D2 | Transport | HTTP long-poll, outbound 443 only |
| D3 | Service wrapping | `kardianos/service` |
| D4 | Self-update | `minio/selfupdate` + SHA256 manifest |
| D5 | Enrollment auth | Ed25519-signed single-use token, org-bound |
| D6 | Agent request auth | HMAC-SHA256 per-agent secret |
| D7 | Key exchange | X25519 ECDH at enroll → HKDF → HMAC key |
| D8 | Tenancy | org → agent (multi-tenant from day one) |
| D9 | Server language | Go (shared protocol structs with agent) |
| D10 | Storage | Postgres + filesystem for uploads |
| D11 | Queue | Postgres `FOR UPDATE SKIP LOCKED` |
| D12 | Console | Go templates + HTMX |
| D13 | Exposure | Cloudflare tunnel |
| D14 | Token policy | 48h TTL, single-use, org-scoped, device cap |
| D15 | Cadence | 30s heartbeat, 5s long-poll hold |
| D16 | Update signing | Ed25519 detached sig (separate key) |
| D17 | OS support | Win 10/11 x64, macOS 13+ (arm64/amd64), Ubuntu 22.04+/Debian 12 |

## Rationale highlights

### D1 Go, not Rust
Static binaries, `GOOS=windows/darwin/linux GOARCH=amd64/arm64` cross-compile in one
command on this host (no toolchain install), and the service/self-update ecosystem
is solved. Rust would cost days before a single heartbeat exists.

### D2 Long-poll, not WebSocket
RMM traffic is bursty and low-bandwidth. Long-poll survives corporate proxies and
EDR TLS inspection that routinely break WebSockets, needs no ping/pong keepalive,
and reuses the exact same HMAC auth path as normal requests. Measured behaviour of
this pattern at 30s heartbeat / 5s hold: ~1 request per 5s per agent, which is
trivial for a single Go server to 50k agents.

### D5 Token format
```
token = base64url(org_id) "." base64url(nonce16) "." base64url(ed25519_sig(org_id || nonce))
```
- Server stores only `sha256(nonce)` + org + expiry + device cap → DB leak doesn't leak tokens.
- Signing key lives in an offline CLI (`rmm-token`), never in the C2 server process.
- Installer only carries this token; deleting it after enroll is safe.

### D6/D7 Enroll → session key
```
agent                                server
  |-- POST /enroll {token, dev_pub} -->|
  |                                    | verify sig, nonce, cap
  |<-- {agent_id, srv_pub} ------------|
  |  K = HKDF(X25519(dev, srv))        |  K = HKDF(X25519(srv, dev))
```
Why ECDH when TLS already protects the channel: it means the server never needs to
*create and store* agent secrets — it stores agent public keys only, and compromise
of a server backup doesn't hand over agent HMAC keys. ~30 lines with
`golang.org/x/crypto/curve25519` + `hkdf`.

### D6 Signature scheme
```
Authorization: RMMv1 <agent_id>:<hex(HMAC(K, method|path|body_sha256|ts))>
X-RMM-Ts: <unix seconds>
```
Server checks ts within ±300s and rejects repeated `(agent_id, ts)`.

### D15 Why those numbers
- Heartbeat 30s: inventory freshness good enough for "online/offline" without
  writing a row every second.
- Poll hold 5s: keeps connection count bounded (`agents × 1/5s`), and `LISTEN/NOTIFY`
  wakes it instantly so a queued command executes with <1s latency in practice.

## Interfaces frozen by these decisions

These names are what Phase 1 and Phase 2 code must use:

```
POST /api/v1/enroll      {token, device_pub_x25519} -> {agent_id, server_pub_x25519}
POST /api/v1/heartbeat   {inventory...}                -> 200
GET  /api/v1/tasks?wait=5s                             -> 200 task | 204
POST /api/v1/tasks/{id}/result {exit,stdout,stderr}    -> 200
POST /api/v1/files/{id}  (chunked upload)              -> 200
GET  /api/v1/files/{id}  (download)                    -> 200
GET  /api/v1/update?os=&arch=&ver=                     -> {url, sha256, sig}
```

Agent on-disk state (`agent.json`):
```json
{"agent_id":"...","hmac_key":"base64","server":"https://rmm.example","enrolled_at":"..."}
```

## Open items explicitly deferred to v2
- mTLS with per-agent certs (needs an internal CA + rotation job)
- Windows ARM64 agent
- Redis / NATS for queue at >50k agents
- Console RBAC beyond single-admin-per-org

## D18 — Desktop/screen capture runs WITHOUT endpoint consent (2026-12-08, OVERRIDE)
Earlier drafts deferred screen capture to v2 pending "consent + legal review".
Requirement (non-negotiable, stated by operator): the operator must be able to
view an enrolled agent's desktop with **no consent prompt on the endpoint**.
This overrides the deferred item above.

Design (verified in code, no consent gate anywhere in `cmd/rmm-agent/*.go`):
1. Operator clicks "desktop" in the console → server mints a **single-use
   ticket** (60 s TTL, constant-time compare on redeem) and enqueues a
   `desktop_start` task (ticket + session id + stream params).
2. Agent picks the task up on its normal outbound long-poll and dials **out**
   to the server over WebSocket, presenting the ticket. No inbound connection
   to the endpoint, no user-facing dialog.
3. Agent streams screen frames (JPEG) silently; server fans frames out to any
   number of browser viewers (latest-frame + 8-slot drop queue).

Trust model: authorization comes from **enrollment** (Ed25519-signed,
single-use token, org-scoped) plus per-agent HMAC-SHA256 wire auth — an
operator who controls the org is trusted to view the fleet. The ticket limits
blast radius: each desktop session is opened by exactly one redeemed ticket.
Keystroke input remains a follow-on; capture itself needs no consent.