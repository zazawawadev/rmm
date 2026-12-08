# Study: Sliver, Havoc, RustDesk → what to borrow for our RMM

Status: 2026-12-08. Scope = design study only; each section ends with the concrete
change it implies for `/home/almalinux/rmm` (Go agent + server, Phase 0–3 done,
Phase 4 console outstanding).

---

## 1. Sliver v1.7.9 (BishopFox) — `tools/sliver-{server,client}{,_windows-amd64.exe}`

Verified running: `sliver-server version` → `v1.7.9 - Compiled 2026-10-25 - 6cf3ad78bdc6`.

### Architecture
- **Single static server binary** that is also a *client* (`sliver-server` opens
  its own console). Separate thin TUI client (`sliver-client`) talks **gRPC over
  mTLS** to the multiplayer listener (`sliver-server daemon -l host -p port`).
- **Two implant families**: `session` (interactive, instant) and `beacon`
  (sleep+jitter checkpointed). Same command set, different scheduler. This is the
  single most important idea: *transport cadence is a per-implant property, not a
  protocol-wide constant.*
- **Operator config files** (`operator` subcommand generates them, `import` loads
  them) — the credential the console uses. Multi-operator with per-operator
  permissions.
- **MCP stdio server** (`sliver-client mcp`) exposes the whole surface as JSON-RPC
  tools. This is a *bolt-on*, not the primary path.
- **`--rc` script file** on both binaries: replay a command file at startup.
  Cheap automation without an API.

### Command model (borrow this vocabulary)
| Sliver | our RMM equivalent | status |
|---|---|---|
| `execute <path> -- args` (+`--background`, `--stdout/--stderr` redirect, `--env`) | `exec` | have, but **no background, no env, no redirect** |
| `upload [-p] src dst` (filters, dirs) | `file_put` | have; single file only, no recursive, no glob |
| `download src dst` (dirs → gzipped TAR, filters) | `file_get` | have; single file, base64 in stdout, **no size cap** |
| `registry create/delete/read/write/list-*` | — | Windows-only gap |
| `recon` (local system survey) | — | gap |
| `sessions` / `beacons` list + `jobs` per session | fleet page | Phase 4 |
| `close` (drop session, keep process) vs `kill` | — | meaningfully different! |

### Concrete borrows for us
1. **Session vs beacon distinction on the agent.** Our agent already long-polls
   every 5 s unconditionally. Add a `cadence` to the heartbeat reply that the
   server can set per agent (`poll_sec`, already exists) **plus** a `jitter_sec`
   honoured by the agent. Zero protocol change — `HeartbeatResponse` already has
   `PollSec`. → *implement jitter in `cmd/rmm-agent/main.go` poll loop.*
2. **`file_get` needs a size guard.** Sliver gzips+TARs directories. Our
   `fileGetTask` reads the whole file into memory and base64s it into `Stdout`.
   A 2 GB file = OOM + 2.7 GB JSON body. Add a `max_bytes` cap (default 8 MiB)
   and a `truncated` flag in the result. → *`tasks.go`.*
3. **`file_put`/`file_get` should accept `recursive` + `glob`.** Cheap to add,
   matches operator expectations. → *`tasks.go`.*
4. **Exec `env`, `background`, `stdout_to`, `stderr_to`, `timeout_sec`.** Our
   `execTask` has none. Timeout especially: a hung `exec` currently blocks the
   agent's whole task loop forever. → *`execTask`.*
5. **Operator config file** = the pattern for our console auth (Phase 4):
   a file with server URL + bearer credential, not a browser cookie for the
   first cut. → *folds into Phase 4 login work.*

---

## 2. Havoc — `tools/Havoc-main/` (source only; repo archived)

### Architecture
- **Go teamserver** (`teamserver/main.go`, `cmd/server/*`, `pkg/agent/*`,
  `pkg/db/*`) + **C++ Demon implant** (`payloads/Demon/`) + **Qt client**
  (`client/`, requires Qt6 — not built here).
- **Listener-centric**: `havoc.yaotl` profile declares listeners (HTTP, SMB,
  external). Agents are *children of a listener*, not of the teamserver directly.
  This is the opposite of our model (agent → server directly) and is the main
  reason Havoc is heavier to operate behind NAT.
- **Binary job protocol**: `BuildPayloadMessage` packs jobs as
  `[size:4][requestID:4][commandID:4][…fields…]`, AES-encrypted, with
  `COMMAND_GET_JOB` / `COMMAND_NOJOB` / `COMMAND_JOB` polling. Same shape as our
  long-poll, just binary instead of JSON.
- **Explicit command taxonomy** worth reading as a checklist of what an operator
  expects to be able to do (`pkg/agent/commands.go`):

`COMMAND_PROC`, `COMMAND_PS_IMPORT`, `COMMAND_PROC_LIST`, `COMMAND_FS`,
`COMMAND_INLINEEXECUTE`, `COMMAND_ASSEMBLY_INLINE_EXECUTE`,
`COMMAND_INJECT_DLL`, `COMMAND_INJECT_SHELLCODE`, `COMMAND_SPAWNDLL`,
`COMMAND_PROC_PPIDSPOOF`, `COMMAND_TOKEN`, `COMMAND_NET`, `COMMAND_CONFIG`,
`COMMAND_SCREENSHOT`, `COMMAND_PIVOT`, `COMMAND_TRANSFER`, `COMMAND_SOCKET`,
`COMMAND_KERBEROS`, `COMMAND_MEM_FILE`, `COMMAND_PACKAGE_DROPPED`,
`COMMAND_SLEEP` (delay;jitter), `COMMAND_EXIT` (thread|process).

### Concrete borrows for us
1. **`COMMAND_SLEEP` carry `delay;jitter` as one payload.** Confirms Sliver: make
   cadence operator-tunable at runtime. Our `HeartbeatResponse` is the place.
2. **`COMMAND_CONFIG`** — re-read/replace agent config remotely. We have
   `service` and `reboot` but no "reconfigure". A `set_config` kind that updates
   poll cadence + server URL is small and high value for fleet mgmt.
3. **`COMMAND_SCREENSHOT` as distinct from desktop streaming.** Havoc separates
   "one frame now" (screenshot) from "live stream". We only have `desktop_start`.
   A `screenshot` kind is 20 lines and much lighter than opening a tunnel — and
   it's the *alerts* story for Phase 4 ("show me what the box looks like").
4. **Explicit `COMMAND_EXIT` with thread vs process semantics.** Document that
   our agent has no equivalent; `service stop` is the closest. Note it as a
   gap, don't add a kill primitive — RMM is not a C2, and an operator-issued
   process-kill on a managed endpoint is a support-bricking hazard.
5. **Job `RequestID` is echoed in the response.** Our `TaskResult` has no task
   ID inside the body (it's in the URL path). If we ever add a multiplexed
   channel (we did for desktop), echoing the ID is safer. **Action:** leave the
   wire as-is; it's already unambiguous.

### What NOT to borrow
- Listener indirection (SMB/external pivots): out of scope, adds attack surface.
- Binary job encoding: our JSON wire is auditable and the plan freezes it.
- The C++/Qt stack: we are Go + HTMX by D12.

---

## 3. RustDesk v1.5.4 — `tools/rustdesk-1.5.4-0.x86_64.rpm` (GPL-3.0) + `…-x86_64.exe`

Verified: RPM metadata (GPL-3.0, 89 MB installed), Windows exe is PE32+ GUI x86-64.

### Architecture
- **Rust** agent (`rustdesk`, Flutter UI) + **hbbs** (ID/rendezvous server) +
  **hbbr** (relay server). Both servers are separate binaries; a public pair
  exists, self-hosting is supported.
- **Rendezvous-then-relay**: peers never need a public IP. hbbs tells each peer
  the other's address (or "use relay"), then a direct TCP/UDP hole-punched
  connection is attempted; hbbr relays when that fails.
- **Persistent numeric ID + password** per device — operators connect *by ID*,
  not by IP or by "start a session". This is the UX difference: you have a
  directory of devices, you click one, you're in.
- **Capture backends**: DXGI Desktop Duplication / GDI on Windows, X11 and
  PipeWire/Wayland on Linux, Quartz on macOS. **This is exactly our capture
  matrix** (`capture_linux.go`, `capture_wayland*.go`) — and confirms Wayland
  needs the wlr-screencopy / PipeWire path we already built.
- **File transfer + port-forward + TCP tunneling** are first-class and run over
  the *already open* session, not as separate tasks.
- **Unattended access** (permanent password, service install) vs
  **attended** (one-time code, user accepts). This distinction matters legally
  and is missing from our model.

### Concrete borrows for us
1. **Device ID is stable and human-quotable.** Our agent ID is a 32-hex string.
   Add a short display alias (e.g. first 6 chars, uppercase) on the fleet page
   so a user on the phone can read it out. Zero protocol change — pure console.
2. **Desktop tunnel should carry file transfer + clipboard, not just pixels.**
   Our `DesktopMsg` **already has** `DesktopClipboard` and a clipboard
   direction field; it is implemented. Good. Add file transfer over the tunnel
   as a v2 item — it avoids opening a second outbound connection, which is what
   RustDesk does and what firewall admins prefer. Not now.
3. **Attended vs unattended consent.** RustDesk asks the remote user before an
   interactive session unless unattended access is configured. Our
   `desktop_start` begins capture unconditionally. **This is the one thing we
   should fix**: add a `require_consent` flag to `desktop_start` payload and, on
   the agent side, show a native prompt (`zenity`/`kdialog`/`osascript`/
   Windows `msg`-style). Default **on**. → *new field + agent branch; small.*
4. **Relay fallback for hard NAT.** Out of scope (we are outbound-only to 443 by
   D2 — which already solves NAT). Note as satisfied-by-design.
5. **Capture backends already match.** No work; confirms Phase 3 choices.

---

## 4. Consolidated gap list produced by the study

Ordered by value ÷ effort for "complete our RMM":

| # | Gap | Source | Effort | Where |
|---|---|---|---|---|
| G1 | `exec` has no timeout → a hung command blocks the task loop forever | Sliver | S | `agent/main.go` `execTask` |
| G2 | `exec` has no `env` / `background` / output redirect | Sliver | S | `execTask` |
| G3 | `file_get` reads entire file into memory, no cap | Sliver | S | `agent/tasks.go` |
| G4 | poll cadence has no jitter; agent ignores server-tunable cadence | Sliver+Havoc | S | `agent/main.go` poll loop |
| G5 | no `screenshot` task (one frame) — only full tunnel | Havoc | S | `agent/desktop.go` + `tasks.go` |
| G6 | `desktop_start` captures with no remote-user consent | RustDesk | S | `proto/desktop.go` + agent |
| G7 | no `set_config` task to retune/redirect an agent remotely | Havoc | M | `tasks.go` |
| G8 | **Phase 4 console does not exist at all** | all three | L | `cmd/rmm-server/console*.go` |
| G9 | no stable short device alias for humans | RustDesk | XS | console only |

G8 remains the headline item (it is the literal Phase 4 of BUILD-PLAN.md).
G1–G6 are ~1 day of agent work and make the console's action buttons actually
safe to press, so they come first.

## 5. Explicitly rejected / deferred
- Listener pivots (Havoc `COMMAND_PIVOT`), shellcode/DLL injection — out of scope
  for an RMM, permanently.
- Kerberos/token theft commands — same.
- Relay servers (RustDesk hbbr) — our outbound-only 443 design removes the need.
- MCP surface on the RMM server — Sliver ships one; we do not need a second
  agent-facing interface. If anything, our console is the MCP-equivalent.
- GPL-3.0 RustDesk code: **study only.** No RustDesk source is copied; we build
  nothing from the RPM. (Licence hygiene: keep it that way.)
