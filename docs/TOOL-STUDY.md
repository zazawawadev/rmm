# Tool Study: Sliver, Havoc, RustDesk → what we adopted

Sources studied (local copies under `tools/`):

| Tool | What we have | Version | Role in this study |
|------|--------------|---------|--------------------|
| Sliver | `tools/sliver-client`, `tools/sliver-server` (Linux exes) + Windows exes | v1.7.9 | Command surface + one-shot capture semantics |
| Havoc | `tools/Havoc-main/` (source archive) | source | Agent inventory schema, beacon timing model |
| RustDesk | `tools/rustdesk-1.5.4-0.x86_64.rpm`, `.exe` | 1.5.4 | Unattended-access pattern (no consent prompt) |

## 1. Sliver — command surface and one-shot capture

Sliver's implant commands were enumerated from the client help. Relevant
categories:

- **Info**: `screenshot`, `info`, `whoami`, `getuid`, `getgid`, `env`, `ping`
- **Session mgmt**: `rename`, `kill`, `background`, `close`, `tasks`
- **Filesystem**: `ls`, `cat`, `download`, `upload`, `mkdir`, `rm`, `grep`
- **Network**: `portfwd`, `rportfwd`, `socks5`, `ifconfig`, `netstat`
- **Listener ops**: `handlers`, `use`, `interact`, `generate`, `stage_encoder`

Lessons adopted:

1. **One-shot capture is a task kind, not a stream.** Sliver's `screenshot`
   returns a single frame. Our `desktop_start` covers live view; a future
   one-shot `screenshot` kind can reuse the same capture backends (already
   produce JPEG). `proto.TaskResult` would need a data field for that.
2. **Beacon sleep + jitter**: Sliver beacon `sleep` with `jitter` (percent).
   Already mirrored in `HeartbeatResponse` (`HeartbeatSec`, `PollSec`,
   `JitterSec` — cited as Sliver beacon sleep delay).
3. **Session naming/renaming**: cheap UX win; consider an `alias` column later.

## 2. Havoc — agent inventory schema

Havoc's `TS_Agents` table (from the source) tracks 26 columns including:
`Username`, `DomainName`, `ExternalIP`, `InternalIP`, `OSVersion`, `OSArch`,
`ProcessName`, `ProcessPID`, `SleepDelay`, `SleepJitter`, `KillDate`,
`WorkingHours`, `FirstCallIn`, `LastCallIn`, `InternalPort`, `MachineIdentifier`.

Adopted (this change): persist `username`, `public_ip`, `uptime_sec` per
heartbeat, exposed via `ListAgents`. The fleet table in the console can show
them. Not adopted yet: `domain_name`, `internal_ip`, `process_name/pid`
(Needs Windows API work), `kill_date`/`working_hours` (Phase 5 scheduling).

## 3. RustDesk — unattended access pattern

The RPM contains the desktop client (Flutter assets, `libdrmtap.so`). The
relevant design pattern is RustDesk's **address book + ACL + passwordless
unattended access**: once an ID is trusted, remote control needs no on-target
prompt.

Adopted: our desktop flow is **server-initiated with no consent prompt** —
a hard requirement:

```
operator click → server mints single-use ticket (60 s TTL)
              → enqueues desktop_start task (queued for agent)
agent long-poll  → picks up task
                → dials OUT over WS with ticket → streams frames silently
```

Verified by grep: no consent/prompt/permission code anywhere in
`cmd/rmm-agent/*.go` (one unrelated comment hit). The agent never asks;
capture backends (`x11grab` via ffmpeg, wl_screencopy via cgo, grim) run
headless.

## 4. Summary of gaps closed / next

- [x] Heartbeat persists user/IP/uptime; `ListAgents(orgID)` in both stores
      (memory + postgres); schema.sql idempotent ALTERs.
- [x] Console fleet view consuming `ListAgents` (Phase 4) — with a result
      drawer and per-agent task history.
- [x] One-shot `screenshot` task kind (returns `DataB64` + `DataMime=image/jpeg`).
- [x] `ls` filesystem browse (Sliver `ls`, Havoc COMMAND_FS).
- [x] `proc_list` / `proc_kill` process management (Sliver `ps`/`kill`,
      Havoc COMMAND_PROC_LIST / COMMAND_PROC).
- [x] `file_put` reachable from the console.
- [x] Background `exec` job output captured to a spool and queryable via the
      `job` kind (Sliver `jobs` / `job <id>`), surviving an agent restart.
- [x] Network tooling: `ifconfig`, `netstat` (recon), `portfwd`, `socks5`,
      and reverse `rportfwd` (Sliver) / COMMAND_NET, COMMAND_PIVOT, COMMAND_SOCKET
      (Havoc). Tunnels are multiplexed over one outbound WebSocket (see below).
- [x] Streaming multi-chunk file transfer (`file_get`/`file_put` with
      `offset`/`append`/`next_offset`/`more`) — large files tile in windows.
- [x] Agent grouping: `alias` (rename) + `tags`; heartbeat never clobbers them.

## 5. Network tunnels (portfwd / socks5 / rportfwd)

The agent is egress-only, so every forward tunnel is dialed OUT by the agent
after a `tunnel_start` task, exactly like the desktop tunnel. One WebSocket
multiplexes many TCP streams by a uint32 id (proto/tunnel.go):

```
operator ──▶ server listener ──(TunOpen stream=id dest=host:port)──▶ agent
          ◀─(TunData id, bytes)── (full duplex) ── agent dials dest
```

- **socks5**: server runs a per-session SOCKS5 server on 127.0.0.1:0; each
  client CONNECT becomes a stream and the agent dials the requested address.
- **portfwd**: server runs a plain TCP listener on 127.0.0.1:0; each accepted
  connection becomes a stream to the fixed target.
- **rportfwd**: agent listens locally and forwards to a target reachable from the
  agent; a plain task (`rportfwd` action start/stop/list), no server socket.

Race note: the server's operator→agent pump waits for the agent's `TunOpened`
before reading, so the first bytes (a client's request) cannot outrun the
agent's stream registration. Ownership of the connection transfers to the stream
on success; the SOCKS handler must NOT `defer conn.Close()`.


- [ ] Agent alias/rename (Sliver UX).