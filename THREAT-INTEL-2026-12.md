# 2026 Threat Intel — what actually matters to this RMM

Collected 2026-12-06 from BleepingComputer / Microsoft Learn / JetBrains bulletins.
Focus: techniques that (a) are unpatched or freshly-exploited, and (b) directly
collide with decisions D5/D6/D7/D16 in `PHASE0-DECISIONS.md`.

---

## 1. Supply chain is now the #1 initial access — our build pipeline is the target

### GlassWorm (active, unpatched, evolving)
- Self-propagating, hits **VS Code Marketplace + OpenVSX + npm + GitHub**, 35k+ installs.
- Hides payload in **invisible Unicode (PUA chars)** so code looks clean in editors.
- C2 via **Solana blockchain memo dead-drops**, Google Calendar event titles as backup,
  BitTorrent DHT for decentralised command distribution. **Takedown-resistant.**
- Attacks the *publisher*: steals GitHub/npm/OpenVSX tokens then publishes more
  infected versions. Extensions auto-update → **silent infection, zero interaction**.
- Oct 2026: used to backdoor **OVHcloud CLI v0.11.0–0.15.0** via a hijacked GitHub
  account that had been compromised **6+ months** beforehand; `preinstall.js` decoded
  a second stage from a Solana memo.

### Microsoft Agent Framework PyPI compromise (Nov 17, 2026)
- Malicious 1.26.1 / 1.26.2 with a **`.pth` startup hook** (`af_runtime_diag.pth`) —
  executed on **every Python start**, even if the package is never imported.
- Two-stage evasion: PyPI quarantined 1.26.1, attacker published 1.26.2 **2.5 min later**.
- Harvested env vars, cloud creds (Azure/AWS/GitHub/Docker/OpenAI), plus **managed
  identity + OIDC tokens** (Azure DevOps, GitHub Actions).
- Exfil endpoint: `webhook.site/<uuid>` (free anonymous webhook services are a
  standing indicator — worth blocking at egress).

### TeamCity CVE-2026-136858 (Dec 2 disclosure, exploited Dec 3)
- **Auth bypass → build agent impersonation.** Agent IDs start at "1" → predictable.
- Impact: receive jobs meant for trusted agents → **steal credentials passed to builds,
  return modified output artifacts that execute attacker code in later builds.**
- Mitigation cited: restrict `/app/agents` to expected source IPs.
- Same vendor: CVE-2026-63077 (Sept) already used by ransomware crews for RCE.

### Concrete impact on us
1. **Build servers are the biggest single point of compromise** — a hijacked CI can
   publish a "clean-looking" signed agent. Our Ed25519 release signature (D16) only
   helps if the signing key is NOT on the CI box.
2. `.pth` / `preinstall.js` / `postinstall` hooks = a whole class of "installer runs
   code before you import anything". Our macOS `.pkg` postinstall and any node tooling
   must be reviewed with that in mind — and never `npm install` untrusted devDeps.
3. Invisible-Unicode scanning belongs in our own repo hygiene: strip PUA codepoints
   (U+E000–U+F8FF) and bidi control chars from source/CI artifacts.
4. **GitHub release immutability** must be ON (OVHcloud's was off — that's how they
   rewrote existing release assets).

---

## 2. ClickFix has evolved — the installer narrative is now the attack

Four 2026 ClickFix chains Huntress documented. ClickFix was "high severity" in their
EDR **nearly 99%** of the time this year.

1. **Lateral movement**: paste → AD enumeration with built-in tools → **reverse SSH
   tunnel** → WinRM to DC → new local admin account.
2. **RAT disguised as IT software**: an **MSI installed "DuskDesk"**, a Node.js RAT
   whose name mimics **RustDesk** (legit RMM). Run key for persistence.
3. **Steganography**: payload hidden in PNG pixel data, unpacked to disk, Run key +
   scheduled task.
4. **Browser-cache payload**: page drops a fixed-size file (17,635 bytes) into the
   browser cache; the pasted command finds it **by exact size**, copies to Temp as a
   .bat and runs it. No network download at all — defeats download-based detection.

Fake "Cloudflare Verify you are human" turnstiles drawn entirely in PowerShell are now
the default lure, including fake progress bars.

### Concrete impact on us
- **Our install.ps1 cradle looks exactly like ClickFix.** EDR will flag
  `powershell -ExecutionPolicy Bypass` + download + `Unblock-File` + service create.
  This is a detection-avoidance problem we must plan for, not wish away:
  - Prefer the **MSI path** for EDR-heavy fleets (fewer script indicators).
  - Sign the PS script if we use it at scale.
  - Never use `-EncodedCommand`, never `iex`, in the shipped cradle.
- **Rogue RMM is a tracked category now** ("Stop ClickFix and Rogue RMMs Before They
  Run", Huntress Dec 10). Your agent will be classified against it:
  - No `HKLM\...\Run` keys — use a service/LaunchDaemon only.
  - No reverse SSH/RDP listeners; outbound 443 to a single pinned host (already D2).
  - No copying a randomly-sized file out of browser cache (avoid that pattern entirely).

---

## 3. Cryptography — a real (if quiet) shake-up mid-2027

- NSA advised national-security systems to accelerate PQC migration.
- **Anthropic + OpenAI jointly disclosed** flaws in the *underlying mathematics* of an
  (unnamed) widely-used algorithm; details withheld, no immediate threat.
- **Bruce Schneier**: a reliable source told him **ECC P-256 is broken**.
- **Google: Chrome stops trusting ECDSA P-256 CA certs from 2027-03-15.**
- Chrome is also pushing a PQC migration deadline.

### Concrete impact on our decisions
- **D5/D16 use Ed25519** — also an elliptic curve. Not known-broken, but if the
  P-256 class of attacks generalises, migration will be needed. **Action:** put the
  signature algorithm behind a version byte in the token (currently `rmm-v1` prefix —
  good) and plan a v2 that can carry ML-DSA (Dilithium) as a second signature,
  **dual-signed during migration** (classic + PQC, verify either or both).
- **D7 X25519 ECDH** — same family. Same mitigation: versioned `HKDF info` string,
  and a path to hybrid X25519+ML-KEM (both are already available in
  `golang.org/x/crypto` + Cloudflare `circl`).
- Do **not** start issuing our own CA with P-256 certs for the mTLS (v2) path.

---

## 4. Windows / Linux platform notes

- **Windows Server 2016 EOL ~Jan 2027** (60-day warning Nov 16) — set our min
  Windows floor accordingly; Server 2012/2016 cannot be patched for new CVEs.
- **21-year-old Linux kernel bug** — crafted **IPv6 packets bypass firewall rules**
  (firewall rule matching bug). Relevant if we advertise "endpoint firewall friendly":
  our agent's outbound-only model is unaffected, but any server-side allowlist by IP
  is **not** trustworthy on unpatched kernels → do not use IP allowlisting as an
  auth control (already true: we use HMAC).
- **Windows 11 26H2** auto-installs on unmanaged devices — assume the OS version
  churns every few months; keep agent OS detection tolerant.
- **Edge Lockdown Mode** disables WebGL/WebGPU — another reason not to pick a
  renderer-heavy console (HTMX already avoids this, D12).
- **Acronis cPanel/WHM/Plesk backup plugin** exploited in the wild (Dec 4) — reminder
  that hosting-panel plugins are a common way into a VPS running our C2. Keep the C2
  VPS minimal: no panels on it.

## 5. AI execution layer is itself an attack surface
- "Vibe hacking" / AI-assisted exploitation lowers the bar (Gen Digital).
- DoorDash and ABA both disclose **AI-powered attacks** in early Dec.
- Implication: automated scanning of our C2 will be constant. Rate-limit `/enroll`,
  log every rejected token, and alert on bursts of invalid Ed25519 sigs.

---

## Action list derived from this intel (add to plan)

- [ ] CI hardening: **GitHub release immutability ON**; require 2FA/hardware keys on
      the org; no long-lived PATs; minimum-permission `GITHUB_TOKEN`.
- [ ] **Release signing key offline** (already D5) — and sign *inside* a reproducible
      build from a locked container, publish SHA256 + Ed25519 sig as **separate assets**
      that also cannot be modified (immutability).
- [ ] Add an **invisible-Unicode / bidi scanner** to CI for our own repo.
- [ ] Block `webhook.site` and similar anonymous webhook domains at C2 egress.
- [ ] **No postinstall/preinstall hooks** in anything we ship; pkg postinstall script
      must be committed, reviewed, and reproducible from the repo.
- [ ] Agent behavioural fingerprint: **no Run keys, no reverse listeners, no browser
      cache extraction** — stay far from rogue-RMM indicators.
- [ ] Prefer MSI over PS cradle on fleets with EDR; document both.
- [ ] Version the crypto: `rmm-v1` signatures, plan `rmm-v2` dual-signing (Ed25519 +
      ML-DSA) and hybrid X25519+ML-KEM. Track the 2027-03-15 Chrome P-256 cutoff.
- [ ] Rate-limit + alert on `/enroll` (burst invalid sigs = scanning).
- [ ] Keep C2 VPS minimal — no hosting panels (Acronis plugin lesson).
- [ ] Min supported Windows: exclude Server 2016 (EOL Jan 2027) from D17.

## Sources
- BleepingComputer: GlassWorm (Oct 2025), OVHcloud CLI backdoor (Oct 20 2026),
  Microsoft Agent Framework PyPI (Nov 18 2026), TeamCity CVE-2026-136858 (Dec 4 2026),
  Anthropic/OpenAI crypto statement + Chrome ECDSA P-256 (Dec 4–5 2026),
  Huntress ClickFix chains (Dec 3 2026), Linux IPv6 firewall bug (Dec 3 2026),
  Acronis cPanel plugin (Dec 4 2026).
- JetBrains bulletin CVE-2026-136858 (Dec 2 2026).
- Microsoft Learn: SmartScreen, Windows Server 2016 EOL notice.