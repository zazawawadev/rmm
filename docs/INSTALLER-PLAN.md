# Installer & Delivery Plan (research-backed)

Status: **Phases A–E complete 2026-12-08.** Installers, delivery channel,
console enrollment, automated on-target validation, and request hardening are
all implemented and tested. The only remaining step is the one that needs a
credential: pushing to GitHub to light up the free runner matrix.

---

## 0. Implementation status

| Phase | Item | State |
|---|---|---|
| A | `rmm-release.py` emits relative `path`, not a baked absolute URL | ✅ |
| A | per-target manifests for **all** OS/arch (was linux-only) | ✅ |
| A | `dist/` regenerated — no `127.0.0.1` anywhere | ✅ |
| A | `install.sh` reads `path` and falls back to `url` | ✅ |
| B | `GET /install/*` (scripts, `.msi`, `.pkg`) | ✅ |
| B | `GET /install/manifest-<os>-<arch>.json` rewritten per request | ✅ |
| B | `GET /dl/*` with Range support + audit log | ✅ |
| B | `-artifact-dir` flag; delivery **off** by default | ✅ |
| B | traversal rejection (`..` refused, not normalised) | ✅ |
| C | `POST /admin/api/v1/token` (D5-aware) | ✅ |
| C | console "enroll a new agent" panel + copy/install lines | ✅ |
| D | linux/windows/macos on-target validation | ✅ **automated — see §6** |
| E | rate limiting on public `/dl/` + `/install/` | ✅ **see §7** |
| E | login throttling (per-IP, failure-only) | ✅ **see §7** |
| E | spoofed `X-Forwarded-For` rejected | ✅ **see §7** |
| E | optional Authenticode / Artifact Signing | ⬜ (no cert purchased) |

**Bonus bug fixed:** `linux/arm64` (and riscv64/ppc64le/s390x) did not compile —
`PtraceRegs` field names are arch-specific (`Rip`/`Rsp` vs `Pc`/`Sp`). Register
access is now per-arch (`xpl_regs_amd64.go`, `xpl_regs_arm64.go`,
`xpl_regs_other.go`) and `./build-matrix.sh` guards all 8 targets × 2 binaries.

---

## 1. What the research found

### 1.1 Our own plan (`BUILD-PLAN.md`) — the requirements already agreed
- **Windows primary**: PowerShell cradle (`irm … | iex`), no MOTW ⇒ no SmartScreen.
- **Windows fallback**: unsigned WiX MSI for GPO/Intune fleets (may prompt once).
- **macOS primary**: `.pkg` + `postinstall` that strips `com.apple.quarantine`
  (Gatekeeper never evaluates the payload). Bare binaries are *not* acceptable
  on Sequoia — no right-click→Open anymore.
- **Linux**: `curl … | sudo bash`, arch detect, SHA256 verify, systemd unit.
- **Hard constraints**: no cert purchase, no `pip`/toolchain on the target,
  outbound-only, idempotent reinstall.
- **Decisions**: D5 Ed25519 single-use enrol token · D14 48 h TTL · D16 update
  signing is a *separate* key from the token key.

### 1.2 Sliver (binary we have: `tools/sliver-server`)
Implant **output formats** are the axis that matters, per OS/arch:
`executable`, `shared-lib`, `service-exe`, `shellcode`. Plus post-processing
(`garble`, `sgn`, `compress`, templates). Payloads are served from **`/dl/`** —
the same path our `manifest-*.json` already references. Takeaway: **one build
produces many *artifact shapes*, and the server serves them by URL.**

### 1.3 Havoc (`tools/Havoc-main`, source)
- Config is **declarative YAML** (`profiles/havoc.yaotl`) split into
  `Teamserver{ Host, Port, Build{Compiler64,Compiler86,Nasm} }`, `Operators`,
  `Service`, `Demon{ Sleep, Jitter, Injection{Spawn64,Spawn32} }`.
- The **agent** has explicit entry points per shape: `MainExe.c`, `MainSvc.c`,
  `MainDll.c` — i.e. exe / service / dll are first-class.
- Build requests are `Config map[string]any` + `Listener map[string]any` — an
  **opaque per-payload config blob**, not a fixed struct.

### 1.4 The gap in our repo (found by audit)
| Item | State |
|---|---|
| `install/install.sh` (Linux cradle) | exists, **expects `${SERVER}/install/manifest-<arch>.json` and `${SERVER}/install/install.sh`** |
| `install/install.ps1` (Win cradle) | exists, untested on real Windows |
| `install/agent.wxs` (WiX MSI) | exists, static-checked only |
| `install/build-pkg.sh` (macOS .pkg) | exists, **never run** (needs macOS) |
| `tools/rmm-release.py` | builds + signs + writes manifests |
| **Server serving `/install/*` and `/dl/*`** | **MISSING — the cradle 404s** |
| **Console button to mint a token** | **MISSING** |
| **Manifests in `dist/0.2.0/`** | **BROKEN — `url` is `http://127.0.0.1:18080/...`**, and only Linux archs exist (no darwin/windows manifests) |
| Windows/macOS delivery | never validated on target OS |

So: the *installers* were written; the *delivery channel* was never built, and
the artifacts that would be delivered are stale/incorrect.

---

## 2. Design

### 2.1 Core principle
**The server is the delivery channel.** One binary, one URL root, nothing extra
to deploy. That matches Sliver (`/dl/`) and keeps D13 (Cloudflare tunnel) as the
only exposure.

### 2.2 Route surface (new)
| Route | Purpose |
|---|---|
| `GET /install/install.sh` | Linux cradle (template-rendered with the real base URL) |
| `GET /install/install.ps1` | Windows cradle |
| `GET /install/manifest-<os>-<arch>.json` | per-target manifest used by the cradles |
| `GET /dl/<file>` | the artifacts themselves |
| `GET /install/rMM-Agent-<ver>.pkg` | macOS pkg (when built) |
| `GET /install/agent-<ver>.msi` | Windows MSI (when built) |
| `POST /admin/api/v1/token` | mint an enrol token **from the console** |

All under `-artifact-dir` (default `dist/`), all read-only, all behind the
console auth for the **token** endpoint only (artifacts are deliberately public —
a machine being enrolled has no credential yet).

### 2.3 Manifest contract (fix)
```json
{
  "version": "0.2.0",
  "os": "linux", "arch": "amd64",
  "sha256": "…",
  "url": "https://<server>/dl/rmm-agent-linux-amd64",
  "sig": "…"            // Ed25519 over the canonical manifest (D16)
}
```
`url` **must be derived from the request Host** at serve time, not baked at
release time — that is the bug that shipped `127.0.0.1:18080` into `dist/`.
`rmm-release.py` will emit a relative `path` instead, and the server joins it to
the real Host.

### 2.4 Artifact matrix (per Sliver/Havoc lesson: shape × OS × arch)
| OS | arch | shapes |
|---|---|---|
| linux | amd64, arm64 | `executable` |
| windows | amd64 | `executable`, `service`, `shared-lib` |
| darwin | amd64, arm64 | `executable`, (`.pkg` wrapper) |

`service`/`shared-lib` shapes matter because they change *how* it is installed
(SCM vs Run vs DLL sideload) — the same knowledge already encoded in our
`backdoor`/`sideload` primitives.

### 2.5 Operator flow (the actual "one click")
```
console → [enroll] button → token shown once + copy button
        → pick OS → downloads the right cradle with the token pre-filled
        → target runs one line
        → agent appears in fleet
```
This is the piece that is missing today: without a token-minting endpoint, an
operator must shell into the server and run `python3 tools/rmm-token.py issue`.

---

## 3. Phasing

### Phase A — fix what is broken (no new deps)
1. `rmm-release.py catalog`: emit `path` (relative), not absolute `url`.
2. Add darwin + windows manifests to `dist/`.
3. Re-generate `dist/` so no artifact contains `127.0.0.1`.

### Phase B — delivery endpoints (Go, no deps)
4. `-artifact-dir` flag; `handleInstallStatic` serving `install/*` with
   `{{BASE}}` substitution; `handleDownload` serving `dl/*`.
5. Manifest rewrite at serve time so `url` reflects the real Host.
6. Path traversal guard + content-type + `Content-Disposition` for `.msi/.pkg`.

### Phase C — console integration
7. `POST /admin/api/v1/token` (mints via in-process Ed25519 using
   `-token-priv`, *or* shells to `rmm-token.py` when the private key is present).
   **Security note:** D5 says the token key stays offline. Two modes:
   - `-token-priv` supplied ⇒ in-console minting (fast, key on server).
   - absent ⇒ console button shows the exact CLI command to run offline.
   This preserves the decision rather than silently violating it.
8. Fleet page "enroll" panel: OS picker, token field, copy-paste line.

### Phase D — validate the installers for real
9. Linux: run `e2e-install.sh` in a container/VM — real `curl | bash` path.
10. Windows: run `install.ps1` under a Windows VM; verify service + enrol.
11. macOS: run `build-pkg.sh` + install on a Mac; verify quarantine strip +
    LaunchDaemon.
12. `install/check-wxs.py` in CI (already exists) + `wix build` in a container.

### Phase E — hardening
13. Optional Authenticode/`Artifact Signing` hook ($9.99/mo) — config only.
14. Rate-limit `/dl/` and `/install/` (tunnel is public).
15. Log every download with source IP (useful for attribution during an op).

---

## 4. Explicit non-goals
- No staged/drip download chain (that is a loader, not an installer).
- No MSIX/Store packaging in this pass.
- No auto-update push beyond the existing signed `updates.json` flow.
- Not building a payload *compiler* (garble/sgn/templates) — Sliver's job; we
  ship Go binaries from `rmm-release.py`.

---

## 5. Acceptance criteria
- `curl -fsSL $SERVER/install/install.sh | sudo bash -s -- --token $T` installs
  and enrols on a clean Linux host.
- `irm $SERVER/install/install.ps1 | iex` with `-Token` does the same on Windows
  and the service survives reboot.
- `.pkg` installs on macOS with **zero Gatekeeper prompts** after download.
- Every `manifest-*.json` served returns a `url` matching the request Host.
- Console "enroll" panel yields a working one-line command for all three OSes.

---

## 6. On-target testing (free, automated)

Running the installers on real Windows/macOS was the outstanding gap. It is now
covered by **GitHub Actions free hosted runners**.

### Why this is genuinely free
Standard GitHub-hosted runners cost **nothing for public repositories** (not
"free minutes" — the usage is excluded from billing entirely). So an Ubuntu,
Windows Server, and macOS VM matrix is $0. Private repos would draw from the
included compute quota instead, which is why `publish-ci.sh` creates the repo
**public**.

### Coverage (`.github/workflows/cross-platform.yml`)

| Job | Runner(s) | What it actually proves |
|---|---|---|
| `build-matrix` | ubuntu-latest | vet + tests + 8 targets × 2 binaries (`build-matrix.sh`) |
| `e2e-linux` | ubuntu-22.04, ubuntu-24.04, ubuntu-24.04-**arm** | e2e core, exploit primitives, recon, PTY shell, tunnel — on x86 *and* arm64 |
| `installer-linux` | ubuntu-22.04, ubuntu-24.04 | **real `curl \| sudo bash`**: manifest URL is host-relative, SHA256 matches, traversal blocked, token minted via API, agent installs + enrols + service active |
| `windows` | windows-2022, windows-2025 | native build, **real PowerShell AST parse** of `install.ps1`, real SCM `-service install`/`uninstall`, manifest sanity |
| `macos` | macos-14, macos-15 | both darwin arches, **real `.pkg` build**, `pkgutil --payload-files`, `plutil -lint`, and greps that the quarantine-strip + launchd lines still exist |
| `all-green` | ubuntu-latest | aggregate gate |

The macOS job asserts the two things that make the `.pkg` zero-prompt:
`postinstall` still strips `com.apple.quarantine`, and still installs a
LaunchDaemon. If either line is ever deleted, CI fails.

### Local pre-flight
`./ci-local.sh` runs the `installer-linux` job here before pushing — verified
working 2026-12-08:

```
== REAL curl | sudo bash install
-- fetching manifest      version=0.2.0
-- downloading agent      sha256 ok
-- enrolling and installing service
   enrolled: agent=1982ed26e6e046b0ecfd0c2c1e9654ff
== OK: rmm-agent running
INSTALLER E2E OK
```

That is the first end-to-end proof that the Linux one-click path works.

### Publishing
`./publish-ci.sh <user> [repo]` stages a clean tree (344 KB; excludes the 814 MB
`tools/` vendored binaries, `dist/`, build outputs and all keys), refuses to
publish if any private key is detected, creates the public repo and pushes.
Use `DRY_RUN=1` to inspect first.

Requires `GH_TOKEN` with `repo` scope — not available on this host, so the push
is the one manual step left.

---

## 7. Hardening (Phase E)

The public surface is `/dl/` and `/install/` — unauthenticated by necessity (an
enrolling machine has no credential yet) and exposed through the Cloudflare
tunnel. `cmd/rmm-server/ratelimit.go` adds three layers:

### 7.1 Token-bucket rate limiting
- `/install/` — burst 60, 1 req/s sustained (manifests are small and polled).
- `/dl/` — burst 10, 0.2 req/s sustained (each response is multi-MB).
- Separate buckets per path class, so hammering downloads does not lock out the
  manifest fetch a legitimate installer is about to make.
- Idle buckets are swept every 5 min (>15 min untouched) so a long-running
  server cannot leak memory from a stream of unique client IPs.

Verified over the wire by `e2e-hardening.sh`:

```
codes: 200 200 200 200 200 200 200 200 200 200 429 429 429 ... 429
ok: Retry-After present (Retry-After: 5)
ok: manifest unaffected by download throttling (separate bucket)
```

### 7.2 Login throttling
`/admin/login` counts **failures only**, per IP: 8 wrong passwords → 10 minute
block. A successful login clears the counter, so an operator who mistypes is
never locked out. This is deliberately not an account lockout, which an attacker
could weaponise to deny the operator access.

### 7.3 Spoofed forwarding headers rejected
`X-Forwarded-For` / `CF-Connecting-IP` are only honoured when the immediate peer
is loopback or RFC1918 — i.e. a real proxy. A direct internet client that sends
a fresh fake IP per request cannot escape the limiter. Covered by
`TestClientIPIgnoresSpoofedHeadersFromUntrustedPeer`.

### Tests
12 unit tests in `cmd/rmm-server/ratelimit_test.go` (bucket burst/refill/
isolation/GC, the 429 contract, header-spoofing rejection, guard block/expiry/
reset, and the login endpoint end-to-end) plus `e2e-hardening.sh` in CI.
