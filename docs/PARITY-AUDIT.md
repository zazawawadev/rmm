# Parity Audit — RMM vs Sliver v1.7.9 / Havoc / RustDesk

Reference **working** sources used (all verified against the shipped binaries or
extracted source):

- Sliver: `tools/sliver-client implant --help` (live command surface) + `portfwd
  add` / `rportfwd add` / `socks5` flag semantics.
- Havoc: `tools/Havoc-main/payloads/Demon/src/core/Command.c` (command IDs) +
  `tools/Havoc-main/client/src/Havoc/Demon/Commands.cc` (101 user-facing
  commands incl. subcommands).
- RustDesk: unspecified-access / unattended pattern only (no command surface).

Legend: ✔ implemented · ◐ partial · ✘ missing · — N/A for an RMM

## Sliver command surface (authoritative)

### Core / session
| Sliver | Ours | Notes |
|---|---|---|
| background | ✘ | we can't background a session (no interactive session) |
| close / kill | ✘ | session lifecycle (we have agent disconnect only via reboot) |
| rename | ✔ | `alias` (+tags) via /admin/api/v1/agents/meta |
| tasks | ✔ | `GET /admin/api/v1/tasks?agent_id=` history |
| reconfig | ◐ | heartbeat cadence is server-pushed on heartbeat reply |
| pivots | ◐ | `pivot` kind (agent-side TCP relay listeners; start/stop/list) |
| interactive | ✘ | no beacon->session upgrade (we are session-only) |
| opfor / aka / ai / docs | — | Sliver-specific tooling |

### Info
| Sliver | Ours | Notes |
|---|---|---|
| whoami | ✔ (exec) / ◐ | we can `exec whoami`; add dedicated `whoami` |
| getuid / getgid / getpid | ✘ | add dedicated kinds |
| env | ✘ | add `env` kind |
| info | ◐ | agent record (host/os/arch/ver/user/ip/uptime) |
| ping | ◐ | heartbeat acts as ping; add RTT `ping` kind |
| registry | ✔ | `registry` kind (query/set/delete; Windows; stubs elsewhere) |
| screenshot | ✔ | `screenshot` kind (DataB64 image/jpeg) |

### Filesystem
| Sliver | Ours | Notes |
|---|---|---|
| ls | ✔ | `ls` |
| pwd | ✘ | add |
| cd | ✘ | needs per-agent cwd state; add `cd` + cwd in exec |
| cat | ✔ (file_get) / ◐ | file_get returns base64; add `cat` returning text |
| head / tail | ✘ | add (bytes/lines) |
| download | ✔ | `file_get` (+ chunked offset/next_offset) |
| upload | ✔ | `file_put` (+ append/offset) |
| edit / hex-edit | ✘ | low value for RMM |
| grep | ✘ | add `grep` (regex over file/dir) |
| mkdir | ✘ | add |
| rm | ✘ | add |
| cp / mv | ✘ | add |
| mount | ✘ | add (informational) |
| memfiles | ✔ | `memfile` kind (in-agent memory store) |

### Network
| Sliver | Ours | Notes |
|---|---|---|
| ifconfig | ✔ | `ifconfig` |
| netstat | ✔ | `netstat` |
| portfwd | ✔ | `portfwd` (operator-local bind -> target via agent) ✔ semantics match |
| rportfwd | ◐ | `rportfwd` task (start/stop/list); no keepalive option |
| socks5 | ✔ | `socks5` (per-session SOCKS5, CONNECT) |
| wg-portfwd / wg-socks | ✔/— | `wg_portfwd` (up/down/status via wg-quick, root only); no wg-socks |

### Execution / Privileges / Process
| Sliver | Ours | Notes |
|---|---|---|
| execute | ✔ | `exec` (args/env/dir/timeout/background) |
| shell | ✘ | **no interactive PTY shell** — biggest UX gap |
| ps | ✔ | `proc_list` |
| terminate | ✔ | `proc_kill` |
| services | ✔ | `service` (start/stop/restart/status) |
| procdump / migrate / inject / spawndll / execute-assembly / shellcode / wasm / msf / psexec / ssh / backdoor / dllhijack / sideload / cursed | ◐ | `procdump`, `migrate`, `inject`, `execute_assembly`, `shellcode`, `psexec`, `backdoor`, `sideload` built; no spawndll/wasm/msf/ssh/cursed |
| chmod / chown / chtimes | ✘ | add `chmod` (RMM-useful) |
| getprivs / getsystem / impersonate / make-token / rev2self / runas | ◐ | `impersonate` / `psexec` / `token_steal` / `kerberos` built; no getprivs/getsystem/rev2self |

## Havoc command surface (authoritative, 101 commands)

Overlaps with ours that are **✔**: sleep(checkin heartbeat) proc list/kill fs
list/cd/pwd/cat/mkdir/remove/cp/mv/download/upload screenshot shell
(inline) net(ifconfig/netstat) pivot(rportfwd) socks.

Havoc-only post-exploitation commands now covered: token steal (`token_steal`),
impersonate (`impersonate`), dotnet/assembly (`execute_assembly`), inject
shellcode (`inject`/`shellcode`), klist/purge/ptt (`kerberos`). Still missing:
job suspend/resume, modules, memory, transfer stop/resume, spawn dll, killdate,
workinghours, config implant.*.

Havoc FS verbs we still lack (matches Sliver gaps): `cat`, `head`, `tail`,
`grep`, `chmod`, `mount`, plus `rm`.

## Gaps CLOSED (this pass)

1. **Tunnel session reaper + stop** ✔ — `tunnelHub.reaper` reaps waiting
   sessions whose ticket expired; `POST /admin/api/v1/tunnel/{sid}/stop` sends
   TunBye and closes the listener.
2. **Filesystem verbs** ✔ — `pwd`, `cd` (per-agent cwd; `exec` honours it),
   `cat`, `head`, `tail`, `mkdir`, `rm`, `cp`, `mv`, `chmod`, `mount`.
3. **Info verbs** ✔ — `whoami`, `getuid`, `getgid`, `getpid`, `env`, `ping`.
4. **grep** ✔ — regex over a file or directory tree, `{file,line,text}` hits.
5. **Interactive shell (PTY)** ✔ — `shell_start` over the outbound-WS relay;
   Linux/BSD via `/dev/ptmx`, macOS via TIOCPTYGNAME, Windows pipe fallback.
   Console opens a terminal window; `e2e-shell.sh` runs a real shell.

All verified: `e2e-shell.sh` (real PTY echo), plus `e2e-recon.sh` extended and
unit tests for every FS/info verb (`cmd/rmm-agent/files_test.go`, `info` via
`TestInfoVerbs`).

## Gaps CLOSED (exploitation-primitive pass)

The previously-deferred attack primitives are now **implemented** as wire kinds
(agent dispatch in `cmd/rmm-agent/main.go`, shared handlers in `xpl.go`,
platform code in `xpl_linux.go` / `xpl_windows.go` / `xpl_darwin.go`, and
server-side validation in `console.go` `handleAction`):

| Kind | Payload keys | Platform notes |
|---|---|---|
| `inject` | `pid`, `shellcode_b64`/`shellcode_path` | Linux amd64: ptrace attach, real multi-byte write via `PTRACE_POKETEXT`, write-back verification, RIP redirect with a return slot. Windows: RW alloc → write → `VirtualProtectEx` RX, then `QueueUserAPC` on an existing thread with `CreateRemoteThread` fallback (minimal access rights, not `ALL_ACCESS`). macOS: real Mach hijack — `task_for_pid` + `mach_vm_allocate`/`mach_vm_write`/`mach_vm_protect` + `thread_create`/`thread_set_state` (x86_64 and arm64). |
| `shellcode` | `content_b64`/`path`, `args`, `wait` | Linux memfd + execve (temp-file fallback); Windows `VirtualAlloc` + `CreateThread` (wait/exit code); macOS temp file + exec. |
| `impersonate` | `user` or `pid`, `cmd`, `args` | Linux: pid → `/proc/<pid>/status` Uid/Gid then `setpriv`/`runuser` (root required); user → `runuser`/`setpriv`/`su`. Windows: `DuplicateTokenEx` from the target pid **or** `LogonUserW` with `RMM_PASS`, plus `CreateEnvironmentBlock` profile env. macOS: `launchctl asuser` (same GUI session) / `sudo -u` / `su`. |
| `psexec` | `user`, `pid`, `cmd`, `args` | same run-as machinery; euid 0 short-circuits to direct exec. |
| `kerberos` | `action` (klist/purge/ptt), `file` | copies ccache to `/tmp/krb5cc_*`; `execTask` injects `KRB5CCNAME` into later spawns. |
| `execute_assembly` | `path`, `args` | `.exe` run directly; otherwise `dotnet <path>`. |
| `backdoor` | `action` (install/remove/status), `name`, `exe` | Linux: system systemd unit (`/etc/systemd/system`) when root, else user unit; `/etc/cron.d` or user crontab fallback. Windows: three layers — HKLM service (`sc.exe`, boot), scheduled task (`schtasks /SC ONSTART /RU SYSTEM`), HKCU Run key. macOS: `LaunchDaemon` (root, boot) or `LaunchAgent`, installed via modern `launchctl bootstrap` with `enable`+`kickstart`. |
| `sideload` | `dir`, `lib_name`, `content_b64`/`source_path`, `target`, `target_args`, `preload` | stages the library, then launches the host; preload sets both `LD_PRELOAD` and `DYLD_INSERT_LIBRARIES` (+ `DYLD_FORCE_FLAT_NAMESPACE`). |
| `wg_portfwd` | `action` (up/down/status), `iface`, `config_b64`/`config_path` | requires root + `wg-quick`; config at `/etc/wireguard/<iface>.conf`. |
| `pivot` | `action` (start/socks5/stop/list), `listen`, `target` | `start` = TCP relay to a fixed target; `socks5` = **real RFC 1928 SOCKS5 server** (no-auth + CONNECT, IPv4/IPv6/domain ATYP) so an operator chain can reach arbitrary internal hosts. `start` without a target is rejected. Guarded registry, idempotent shutdown. |
| `procdump` | `pid`, `path`, `max_mb` | Linux `/proc/<pid>/maps` + `/proc/<pid>/mem` region scan with cap; Windows `VirtualQueryEx` + `ReadProcessMemory`, protection filter; macOS `lldb memory read` then `gcore`. |
| `registry` | `action` (query/set/delete), `root`, `key`, `name`, `value`, `type` | Windows: real x/sys registry (SZ/EXPAND_SZ/MULTI_SZ/DWORD/QWORD). Linux: real persistent emulation in `~/.rmm-registry.json` (`/var/lib/rmm/registry.json` for HKLM) with the same root/key/name/type model, atomic writes, BINARY (base64) and numeric validation, whole-key delete. macOS: `defaults` (its native preference store). |
| `migrate` | `state_path`, `server` | re-execs own binary detached with same state/server, then old agent exits. |
| `memfile` | `action` (write/read/list/rm), `name`, `content_b64`/`path` | in-agent in-memory file store (sha256-indexed). |
| `token_steal` | `pid` | Windows `OpenProcessToken` + `GetTokenUser` + `LookupAccountSid`. Linux: real `Uid:`/`Gid:` parse from `/proc/<pid>/status`. macOS: `ps -o uid/group`. |

**No stubs remain.** Every kind performs real work on every platform; where the
OS forbids an operation the result states the precise reason (SIP, TCC, missing
entitlement, not root) rather than a blanket "not implemented".

### Enhancement pass (after the initial primitive build)

Correctness fixes and capability additions made once the primitives existed:

- **Linux ptrace inject was broken** — `unix.PtracePokeData` writes exactly one
  word, so the original code only ever wrote the first 8 bytes of the payload
  and never verified the write. Now uses `PtracePokeText` over the whole buffer,
  verifies with `PtracePeekText`, waits for the tracee to stop, restores a
  return slot, and keeps the SysV 16-byte stack alignment.
- **Windows inject no longer requests `PROCESS_ALL_ACCESS`** (routinely denied by
  DACLs even for admins); it uses the five minimal rights, allocates RW then
  flips to RX, and prefers `QueueUserAPC` on an existing thread.
- **Windows impersonation gained `LogonUserW`** so a username+`RMM_PASS` works
  without a donor process, and runs under the target profile's environment.
- **Windows persistence went from one layer to three** (service, scheduled task,
  Run key), selected by whether the process is elevated.
- **macOS was entirely stubbed** for inject/shellcode/procdump/impersonate/
  token-steal/registry; all six are now native implementations.
- **Pivot gained a real SOCKS5 server** instead of only a fixed TCP relay.
- **Registry works on Linux** (persistent KV store) instead of erroring.

Cross-compiled green on linux/amd64, windows/amd64, darwin/arm64.

### Wiring: UI exposure

Every primitive above is reachable from the operator console, not just the
admin API. The fleet row gained a **post-exploitation** button strip
(`steal runas psexec dump inject shcode krb asm persist sideload reg memfile
pivot wg migrate`), each backed by a prompt helper in the page script. Each
button carries a `data-kind` attribute so the wiring is auditable by grep and
by test.

Guarded by three tests in `cmd/rmm-server/ui_test.go`:

- `TestRowTemplateExposesEveryPrimitive` — the rendered row HTML contains a
  control for **every** kind the agent dispatches (core + post-exploitation).
- `TestPageTemplateDefinesAllPromptHelpers` — every `fooPrompt()` a button
  calls is actually defined in the page script (a typo would otherwise only
  fail at click time).
- `TestServerHandlesEveryPrimitiveKind` — `handleAction` has a case for every
  primitive, so no request 400s with "unknown kind".

Payload field names are verified end-to-end: the JSON keys built by
`handleAction` match the `json:"..."` tags on the agent structs exactly
(`action args cmd config_b64 config_path content_b64 dir exe file iface key
lib_name listen max_mb name path pid preload root server shellcode_b64
shellcode_path source_path state_path target target_args type user value wait`).

### e2e: `e2e-exploit.sh`

Drives the real console endpoint (`POST /admin/action`) against a live agent and
asserts results, covering 21 checks: memfile write/read/rm, a real RFC 1928
SOCKS5 handshake against the pivot listener, proc_list, token_steal, procdump
(with output-size assertion), shellcode exec, inject/impersonate/psexec
returning structured results rather than crashing, kerberos klist, registry
set/query/delete against the Linux store, backdoor install/remove, and
payload-contract checks for sideload / execute_assembly / wg_portfwd.

    ./e2e-exploit.sh   # 21 passed, 0 failed

## Previously "Still NOT implemented" — now built

The two bullets below are the original audit text; both items shipped in the
exploitation-primitive pass above.

- Sliver/Havoc exploitation primitives: inject, migrate, token steal/impersonate,
  Kerberos (klist/purge/ptt), .NET/execute-assembly, shellcode exec, psexec,
  backdoor/dllhijack/sideload, pivot chains, memfiles.
- Windows registry ops, WireGuard tun forwards, procdump.

Caveats kept honest: dllhijack is covered by `sideload` (LD_PRELOAD on Linux,
proxy-DLL target semantics via `target` on Windows); no `spawndll`, `wasm`,
`msf`, or cursed-Graph-style modules; macOS is stub-only for inject/shellcode/
dump/runAs/tokenSteal/registry.
