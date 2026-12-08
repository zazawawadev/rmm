# RMM Build Plan — one-click, no-signature install (Windows + macOS)

Goal: download → double-click → agent installed and checking in. No cert purchase,
no "click fixing" (no Run anyway / Open Anyway dance).

---

## Fact-check results (verified online 2026-12-06)

| Claim | Verdict | Source |
|---|---|---|
| SmartScreen checks downloaded files by hash + signature reputation; MOTW is the trigger | ✅ Confirmed | learn.microsoft.com SmartScreen overview |
| SmartScreen checks "downloaded apps **or app installers**" — so an unsigned MSI *can* still trigger it | ⚠️ **Corrected** — earlier claim "MSI = always silent" was too strong | same |
| SmartScreen does NOT check files without MOTW (internal/network/unblocked files) | ✅ Confirmed | same ("doesn't protect against files on internal locations") |
| ZIP-distribution trick to dodge SmartScreen warnings (KeePass method) | ✅ Confirmed | Wikipedia SmartScreen / KeePass FAQ |
| Azure Trusted Signing renamed → **Artifact Signing**; $9.99/mo base (5k sigs), $99.99 premium | ✅ Confirmed | azure.microsoft.com/pricing/details/artifact-signing |
| macOS Sequoia removed right-click→Open bypass; now "Open Anyway" in System Settings | ✅ Confirmed | Wikipedia Gatekeeper |
| Gatekeeper only evaluates files carrying the quarantine flag → `xattr -d com.apple.quarantine` fully bypasses it | ✅ Confirmed | Wikipedia Gatekeeper |

### The two real corrections
1. **Unsigned MSI is not a guaranteed SmartScreen bypass.** SmartScreen evaluates
   "apps or app installers" — an unsigned MSI downloaded with MOTW can still draw
   the blue "Windows protected your PC" screen on first run. The *guaranteed*
   no-prompt routes are: strip MOTW, or sign, or Store/MSIX.
2. **On Sequoia the macOS fallback is worse than described:** no right-click→Open
   anymore; unsigned+quarantined apps need System Settings → Privacy & Security →
   "Open Anyway" (2+ clicks). Quarantine stripping is therefore mandatory, not
   optional, for the zero-click goal.

---

## Delivery strategy (the no-cert recipe)

### Windows — primary: PowerShell cradle (zero prompts, guaranteed)
PowerShell's `Invoke-WebRequest`/`BitsTransfer` does **not** stamp Mark-of-the-Web
on what it downloads → SmartScreen never sees the payload.

```
User double-clicks install.ps1 (or runs:  irm https://rmm.example/i.ps1 | iex)
  → downloads agent.exe to %ProgramData%\RMM\
  → Unblock-File (belt & braces)
  → sc create RmmAgent binPath= ... start= auto   (or NSSM/service wrapper)
  → sc start RmmAgent
  → agent checks in; installer deletes itself
```
Caveats: execution policy (`-ExecutionPolicy Bypass` in the cradle line),
AMSI on very strict fleets. Fallback for those: signed cradle or MSI.

### Windows — fallback: unsigned MSI (works, may draw one SmartScreen prompt)
- WiX-built MSI, silent custom action installs the agent service.
- If SmartScreen still fires (new machine, no reputation), one "Run anyway"
  click. Acceptable fallback, not the primary path.

### Windows — escape hatches if we ever want zero-click + zero-prompt with a cert
- **Artifact Signing $9.99/mo** (formerly Trusted Signing): instant SmartScreen
  reputation, cloud HSM, no hardware token. Cheapest "legal" route.
- **MSIX/Store**: Store certificate signs everything; sideload with a
  self-signed cert trusted once per machine.

### macOS — primary: .pkg + postinstall quarantine strip
```
User double-clicks rmm.pkg
  → Installer.app (Apple-signed) runs postinstall script
      → copies agent to /Library/Application Support/RMM/
      → xattr -dr com.apple.quarantine <paths>
      → writes /Library/LaunchDaemons/com.rmm.agent.plist
      → launchctl bootstrap system /Library/LaunchDaemons/...
```
Key fact: Installer.app is signed, and the *unpacked* files get no quarantine
flag of their own if the postinstall strips it — Gatekeeper never evaluates.
(If we ship a bare .app/.binary instead, Sequoia demands "Open Anyway" — avoid.)

### macOS — cradle alternative
`install.sh` double-clicked via a tiny .app wrapper, or `curl ... | bash`:
download → `xattr -d com.apple.quarantine` → LaunchDaemon install. Same effect.

---

## Build phases

### Phase 0 — Decisions — **SETTLED 2026-12-06**

| # | Decision | Chosen | Rejected / why |
|---|---|---|---|
| D1 | Agent language | **Go 1.22+** | Rust (build toolchain pain on this box, slower iteration). Go: static binary, trivial cross-compile, mature service libs |
| D2 | Transport | **HTTP long-poll over 443, outbound-only** | WebSocket (proxies/EDR break it, reconnect logic harder, same throughput at RMM cadence) |
| D3 | Service wrapping | `kardianos/service` | Hand-rolled per-OS wrappers = 3× the bugs |
| D4 | Self-update | `minio/selfupdate` + SHA256 manifest | Custom updater; keep previous binary for rollback |
| D5 | Enrollment auth | **Ed25519-signed single-use token** (`token = b64org.b64nonce.ed25519sig`) | Opaque DB-only token (needs round trip before agent can even try); JWT (overkill, no revocation) |
| D6 | Session/agent auth | **HMAC-SHA256 request signing with per-agent secret**, negotiated at enroll | mTLS (cert issuance/rotation overhead in v1, add later) |
| D7 | Key exchange at enroll | **X25519 ECDH** → derive HMAC secret server-side, agent stores its copy | Plaintext token → key (fine over TLS, but ECDH is ~30 lines and removes server-side secret-at-rest) |
| D8 | Tenant model | **org → agent**, single-use token bound to org | Flat single-tenant (impossible to retrofit without migration) |
| D9 | Server language | **Go** (same repo, shared protocol structs) | Node (dual-language = duplicate protocol types) |
| D10 | Server storage | **Postgres** (agents, orgs, tokens, tasks, audit) + filesystem for uploads | SQLite (fine to prototype, but concurrent task workers + audit want PG) |
| D11 | Task queue | **Postgres `FOR UPDATE SKIP LOCKED`** | Redis (extra moving part; PG handles <50k agents) |
| D12 | Console | **Go html/template + HTMX** | React SPA (build pipeline + npm = slow to iterate on this host) |
| D13 | Exposure | **Cloudflare tunnel**, same pattern as `~/cloudflare` notes | Open inbound 443 (VPS IP exposure, need ingress firewall) |
| D14 | Enrollment token lifetime | **48h TTL, single use, org-scoped, max N devices** | Permanent token (leaks = permanent access) |
| D15 | Agent check-in cadence | **30s heartbeat, 5s long-poll hold (poll returns immediately on task)** | 1s polling (server load); 5min heartbeat (too slow for remote actions) |
| D16 | Update manifest signing | **Ed25519 detached signature** (separate key from token key) | SHA256 only (anyone with write access to CDN can push a payload) |
| D17 | Supported OS v1 | Windows 10/11 x64 + Server 2019/2022/2025 (NOT Server 2016 — EOL Jan 2027), macOS 13+ (arm64+amd64), Ubuntu 22.04+/Debian 12 |

> **Amendment 2026-12-06 (see `THREAT-INTEL-2026-12.md`):** Server 2016 dropped from D17
> (EOL ~Jan 2027). Crypto-agility added: signatures stay `rmm-v1` but MUST carry a
> version byte so a `rmm-v2` (Ed25519 + ML-DSA dual-sign, hybrid X25519+ML-KEM) can be
> introduced. Driver: Chrome stops trusting ECDSA P-256 CA certs on 2027-03-15 and
> Schneier reports P-256 may be broken. Windows ARM (no demand yet) |

**Concrete token wire format (D5):**
```
<base64url(org_id)>.<base64url(nonce[16])>.<base64url(ed25519_sig(org_id||nonce))>
```
Server keeps only `hash(nonce)` in DB to enforce single-use; signing key stays offline
in the token issuer (CLI script), so the C2 server never holds the private key.

**Enrollment flow (D5+D6+D7):**
1. Agent POSTs `{token, device_pub_x25519}` to `/api/v1/enroll`.
2. Server verifies sig → checks nonce unused + org device cap → computes shared secret
   via X25519(server_priv, device_pub) → returns `{agent_id, server_pub_x25519}`.
3. Both sides derive `HMAC key = HKDF(shared_secret, info="rmm-v1")`.
4. Every later request: `Authorization: RMMv1 <agent_id>:<hex(hmac(method+path+body+ts))>` + `X-RMM-Ts`.
5. Server rejects clock skew > 300s and any replayed (agent_id, ts) pair.

### Phase 1 — Agent MVP (Go) — **DONE 2026-12-06 (e2e green)**
- [x] Check-in loop: POST /api/v1/heartbeat (inventory) with HMAC header per D6.
- [x] Long-poll: GET /api/v1/tasks?wait=5s → task or 204, wakes via in-server notify.
- [x] Task execution: `exec`.
- [x] **All five wire kinds implemented** (`cmd/rmm-agent/tasks.go`): `exec`,
      `reboot` (delay, reported *before* the shutdown), `service`
      (start/stop/restart/status via systemctl/launchctl/sc.exe), `file_get`
      (base64 in stdout), `file_put` (creates parent dirs, octal mode).
      Unit tests + e2e `file_put`→`file_get` round-trip.
- [x] **Remote desktop (`desktop_start`)**: outbound WebSocket tunnel
      (`internal/ws`, hand-rolled RFC 6455, no dependency). Operator starts a
      session → single-use 60s ticket travels inside the HMAC-authenticated
      task → agent dials out and streams JPEG frames → operator attaches and
      sends keyboard/mouse events.
- [x] **Linux capture, two backends selectable via `RMM_CAPTURE`:**
      - `x11` (default when `DISPLAY` is set): `ffmpeg -f x11grab` subprocess,
        no cgo. Input via `xdotool`.
      - `wayland`: **native wlr-screencopy** (`internal` cgo binding generated
        from the upstream XML with `wayland-scanner`). No X server, no external
        tool. Input via `wlr-virtual-pointer`/`wlr-virtual-keyboard` when the
        compositor exposes them, else falls back to `xdotool`.
      Wayland capture is **verified against a real headless compositor**
      (Cage 0.2.0 nested in Weston headless) — see `e2e-desktop-wayland.sh`.
      Windows/macOS capture+input remain stubs that report unsupported.
- [x] **Browser live viewer** (`cmd/rmm-server/desktop_viewer.go`):
      `GET /admin/api/v1/desktop/{session}/view` serves a dependency-free page
      that decodes the tunnel envelope, paints JPEG frames to a `<canvas>`, and
      forwards mouse/keyboard/wheel back over the same socket. **Verified in the
      VS Code integrated browser against the real headless compositor: live
      canvas, ~12 fps / ~310 KiB/s, 887 frames streamed.**
- [x] Identity: enroll per D5/D6/D7; state file 0600 in ProgramData/Application Support.
- [x] `/once` + `-enroll-only` test modes; heartbeat failure is fatal under test.
- [x] Verification: `./e2e.sh` proves enroll → heartbeat → long-poll → exec → result,
      seat replay rejected (409), tampered HMAC rejected (401).
- [ ] Self-update: verify Ed25519 manifest (D16) + SHA256, swap, keep rollback
      binary — Phase 3 alongside installers.
- [ ] Windows/Linux service wrapper (`kardianos/service`) — Phase 3.
- [ ] Audit log: every remote action appended locally + shipped to server — Phase 3.

### Phase 2 — Server (C2, Go) — **DONE 2026-12-06 (Postgres + NOTIFY verified)**
- [x] API: enroll, heartbeat, task poll, task result, admin enqueue/result.
- [x] Storage: Postgres via pgx/v5 (`internal/store/postgres`), schema auto-applied
      on start. `-dsn` / `RMM_DSN`; falls back to in-memory for tests.
- [x] Queue: `FOR UPDATE SKIP LOCKED` claim — safe with N app instances.
- [x] Device cap race fixed: `SELECT ... FOR UPDATE` on the token row before the
      seat count (30 goroutines → exactly 3 granted).
- [x] Cross-instance wake via Postgres `LISTEN/NOTIFY` (`pg_notify` on enqueue,
      dedicated LISTEN conn, auto-reconnect with backoff). Measured 13 ms.
- [x] Auth: agent = HMAC header (D6); console = session cookie (Phase 4).
- [x] Replay defence: `(agent_id, nonce)` seen-set, 300 s TTL.
- [x] Contract tests: shared `store.Suite` run against BOTH backends +
      concurrency tests (in-process and real PG).
- [x] Token issuer CLI `tools/rmm-token.py` (offline Ed25519), SQL emits kept.
- [ ] Operator CLI to call admin endpoints (Phase 4, with the console).

**Verify:** `go test ./...`, `RMM_TEST_DSN=... go test ./internal/store/...`,
`./e2e.sh`, `RMM_DSN=... ./e2e.sh`, `RMM_DSN=... ./e2e-notify.sh`.

### Phase 3 — Installers (the "one click" deliverable) — **MOSTLY DONE 2026-12-06**

**Verified on this Linux host:**
- [x] `rmm-agent -service install|uninstall|start|stop|run` (kardianos/service).
      Installs a real systemd unit, enabled at boot. Confirmed `active (running)`
      and heartbeating into Postgres.
- [x] Uninstall stops the service and deletes `agent.json` so credentials do not
      survive a reinstall.
- [x] `install/install.sh` — Linux cradle: arch detect, manifest fetch, SHA256
      verify, enroll, service install, health check. Idempotent (upgrade path).
- [x] Self-update: signed manifest (Ed25519) + SHA256, atomic swap,
      `agent.old` rollback. **Verified 0.1.0 -> 0.2.0 end to end.**
- [x] `tools/rmm-release.py` — keygen / build (5 targets) / catalog (sign) / verify.
- [x] Cross-language signature test: Python-signed manifest verifies in Go.
- [x] A correctly-signed manifest pointing at the wrong bytes is still refused
      (`ErrHashMismatch`) — hash and signature are independent checks.

**Written, not runnable here (needs the target OS):**
- [ ] `install/agent.wxs` — WiX 4 MSI for Windows (service install + enroll
      custom action). Build on Windows or in a WiX container.
      **Statically verified**: `install/check-wxs.py` (well-formed XML, every
      `$(var.X)` defined or guarded, `FileRef`/`ServiceControl`/`Custom` all
      resolve). It caught a real bug: `$(var.Server)` was used twice and never
      defined, so the MSI could not build at all.
- [ ] `install/install.ps1` — Windows cradle (primary zero-prompt path);
      IWR omits MOTW, then Unblock-File, hash verified before execution.
      **Verified with a real PowerShell 7.4 engine**: parses clean (427 tokens),
      passes PSScriptAnalyzer (except intentional `Write-Host`), and parses as
      Windows PowerShell 5.1 would (ANSI, BOM stripped). Fixed: declared-but-
      unused `$Version`, and non-ASCII dashes that PS 5.1 renders as mojibake.
- [ ] `install/build-pkg.sh` — macOS `.pkg`; postinstall strips quarantine and
      loads a LaunchDaemon.

**Windows verification script:** `./e2e-windows.sh` cross-compiles all targets,
compiles the Windows test binaries, lints `install.ps1` with a real PowerShell,
and checks `agent.wxs`. It cannot cover SCM behaviour, SmartScreen, MSI install,
or Windows capture/input — those need a Windows host (or a licensed WiX build).

**Remaining for Phase 3:**
- [ ] Test the MSI and `.pkg` on real Windows/macOS hosts.
- [ ] Publish `manifest-<arch>.json` from the release tool (install.sh reads it).
- [ ] Audit log shipped to server.

**Verify:** `./e2e-desktop.sh` (tunnel + real frames via lavfi),
`./e2e-desktop-wayland.sh` (real headless compositor).

### Free desktop testing environment (no subscription)
Xvfb is **not packaged for AlmaLinux 10** and Weston's screenshooter is gated
behind an authorisation prompt, so the working combination is:

```bash
sudo dnf install -y --enablerepo=epel,crb weston cage wayland-devel \
     wlroots-devel libxkbcommon-devel
weston --backend=headless-backend.so --idle-time=0 --width=1280 --height=720 &  # host
export WAYLAND_DISPLAY=wayland-1
cage -d -- weston-terminal &      # wlroots kiosk -> exposes wlr-screencopy
export WAYLAND_DISPLAY=wayland-0
./e2e-desktop-wayland.sh          # or: RMM_CAPTURE=wayland go test ./cmd/rmm-agent -run Screencopy
```

No GPU, no DRM master, no root, no VNC server, no cloud trial. Cage 0.2.0 does
not expose the virtual-input managers, so input injection cannot be proven
there; any of sway/Hyprland/wayfire/labwc/niri/KDE can.

**Why Cage has no seat:** Weston's headless backend creates no input devices, so
Cage's `wlr_seat` is never populated and its virtual-input managers are not
advertised (`/tmp/wlprobe` shows no `wl_seat`). Enabling that protocol object
(Cage binary does contain `wlr_virtual_*_manager_v1_create`) is a test-rig
issue, not an agent issue: the browser→server→agent input path is verified
(agent logs `desktop: input key_down`), only the final injection into a seat
cannot be exercised here.

### Phase 4 — Console
- [ ] Fleet list: online/offline, last seen, OS, version, agent uptime.
- [ ] Remote actions in the UI. **Agent side is already done** — all five task
      kinds plus the desktop tunnel exist, so the console only needs to enqueue
      `exec`/`service`/`file_get`/`file_put`/`reboot`/`desktop_start` and render
      `<canvas>` + forward input events over the existing viewer socket.
- [ ] Alerts: agent offline > N min, disk > X%, update available.
- [ ] Start as server-rendered pages (HTMX/Go templates) — no SPA until needed.

### Phase 5 — Hardening & distribution polish
- [ ] **CI/supply-chain hardening (top priority per 2026 intel):**
      GitHub release immutability ON, hardware-key 2FA, no long-lived PATs,
      minimal `GITHUB_TOKEN`, keys never on CI, reproducible build container.
- [ ] Invisible-Unicode / bidi-control scanner in CI (GlassWorm class).
- [ ] No `postinstall`/`preinstall` hooks in anything shipped; pkg postinstall is
      committed + reviewed + reproducible.
- [ ] Egress blocklist for C2: `webhook.site` and similar anonymous webhook domains.
- [ ] Rate-limit + alert `/enroll` (burst invalid sigs = automated scanning).
- [ ] Agent must avoid rogue-RMM indicators: no `Run` keys, no reverse SSH/RDP
      listener, no browser-cache payload extraction, no `-EncodedCommand`/`iex`.
      Rogue RMM + ClickFix are a tracked EDR category (Huntress, Dec 2026).
- [ ] Prefer MSI path for EDR-heavy fleets; PS cradle is for lighter environments.
- [ ] Crypto-agility: version byte in token + update manifest; plan dual-signing.
- [ ] AV allowlist submissions: Microsoft Defender, CrowdStrike, Sophos,
      Symantec (free forms; behavior-based flags ignore signing anyway).
- [ ] No packers, standard PE sections, boring protocol → fewer heuristic hits.
- [ ] Domain reputation: serve installers from the same domain as the console
      (SmartScreen weighs download origin).
- [ ] Optional later: Artifact Signing ($9.99/mo) if SmartScreen reputation
      ever matters for a public download page.
- [ ] Staged rollout: agent version pinning per org; canary agents.

---

## Risks / gotchas (from fact-check)

1. **Unsigned MSI may still draw one SmartScreen prompt** on fresh machines —
   that's why the PS cradle (MOTW-free download) is the primary Windows path.
2. **Sequoia has no right-click→Open** — any quarantined unsigned binary needs
   "Open Anyway" in System Settings. Strip quarantine in every mac path.
3. **Execution policy** can block the PS cradle on locked-down fleets — the MSI
   fallback exists for exactly that.
4. **EDR behavior flags** (SYSTEM service + outbound 443 + remote shell) are
   independent of signing — allowlist submissions are the fix, not certs.
5. **Auto-update must be signed-by-hash at minimum**; without it a bad update
   bricks the fleet. Rollback = keep previous binary.

---

## Repo layout (proposed)

```
rmm/
  BUILD-PLAN.md          ← this file
  agent/                 ← Go agent (cmd/rmm-agent)
  server/                ← Go/Node C2 API + console
  install/
    install.ps1          ← Windows cradle (primary)
    agent.wxs            ← WiX MSI source (fallback)
    postinstall          ← macOS pkg script
    build-pkg.sh         ← pkgbuild + productbuild wrapper
  deploy/
    tunnel/              ← cloudflared config (reuse espaceclient pattern)
```

## Immediate next step
Phase 0 decisions (agent language confirmed Go? protocol WebSocket vs
long-poll? token format?) then scaffold `agent/` + a stub server so the
check-in loop can be tested against a real endpoint.