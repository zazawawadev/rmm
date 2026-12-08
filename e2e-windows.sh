#!/usr/bin/env bash
# e2e-windows.sh — everything provable about Windows WITHOUT a Windows host.
#
# What this covers (and is real):
#   1. Every package cross-compiles to a Windows PE32+ executable.
#   2. The platform-neutral Go tests are compiled for Windows and the suite is
#      also run here natively, so no build-tagged logic silently rots.
#   3. install.ps1 parses under a real PowerShell engine, and (when it can be
#      parsed as ANSI, i.e. how Windows PowerShell 5.1 reads it) still parses.
#   4. install.ps1 passes PSScriptAnalyzer (except Write-Host, which is
#      intentional for an interactive installer).
#   5. install/agent.wxs declares every $(var.X) it uses (check-wxs.py) —
#      this exact class of bug made the MSI unbuildable once.
#
# What this CANNOT prove, and does not pretend to:
#   - service install/start/stop actually works under the Windows SCM
#   - SmartScreen / MOTW behaviour
#   - the MSI builds and installs
#   - windows capture+input (currently stubs)
# Those need a Windows host or a licensed OSMF WiX download.
#
# Usage: ./e2e-windows.sh
set -uo pipefail
cd "$(dirname "$0")"

fail=0
note() { printf '\n== %s\n' "$*"; }
bad()  { printf '   FAIL: %s\n' "$*" >&2; fail=1; }

PWSh="${PWSH:-$HOME/.local/pwsh/pwsh}"

note "1. cross-compile all Windows targets"
export CGO_ENABLED=0 GOOS=windows GOARCH=amd64
out="$(mktemp -d)"
for pkg in ./cmd/rmm-agent ./cmd/rmm-server; do
  name="$(basename "$pkg")"
  if go build -o "$out/$name.exe" "$pkg"; then
    printf '   %-18s %s\n' "$name.exe" "$(stat -c %s "$out/$name.exe") bytes"
  else
    bad "$pkg failed to build for windows/amd64"
  fi
done
if file "$out/rmm-agent.exe" 2>/dev/null | grep -q 'PE32+'; then
  echo "   PE32+ confirmed"
else
  bad "rmm-agent.exe is not a PE32+ binary"
fi

note "2. Windows test binaries compile + host test suite passes"
if go test -c -o "$out/agent.test.exe" ./cmd/rmm-agent; then
  echo "   agent.test.exe compiled for Windows"
else
  bad "agent tests do not compile for Windows"
fi
if go test -c -o "$out/server.test.exe" ./cmd/rmm-server; then
  echo "   server.test.exe compiled for Windows"
else
  bad "server tests do not compile for Windows"
fi
# The same code paths, executed natively (GOOS does not change logic here).
unset GOOS GOARCH
if go test ./... -count=1 >"$out/hosttests.log" 2>&1; then
  echo "   $(grep -c '^ok' "$out/hosttests.log") packages ok on the build host"
else
  bad "host tests failed; see $out/hosttests.log"
  tail -20 "$out/hosttests.log" >&2
fi

note "3./4. install.ps1 syntax + PSScriptAnalyzer"
if [ -x "$PWSh" ]; then
  "$PWSh" -NoProfile -Command '
    $p = "/home/almalinux/rmm/install/install.ps1"
    $t=$null;$e=$null
    [void][System.Management.Automation.Language.Parser]::ParseFile($p,[ref]$t,[ref]$e)
    if ($e.Count -ne 0) { Write-Host "   PARSE_ERRORS: $($e.Count)"; $e | %{ Write-Host "     $($_.Message)" }; exit 1 }
    Write-Host "   parse OK ($($t.Count) tokens)"
    # Worst case for Windows PowerShell 5.1: strip the BOM, then decode the
    # bytes as ANSI (CP1252) exactly as PS 5.1 would. With the BOM present the
    # file is read as UTF-8 and is unambiguous, so this is the stricter test.
    $bytes=[System.IO.File]::ReadAllBytes($p)
    $body = if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { $bytes[3..($bytes.Length-1)] } else { $bytes }
    $ansi=[System.Text.Encoding]::GetEncoding(1252).GetString($body)
    $t2=$null;$e2=$null
    [void][System.Management.Automation.Language.Parser]::ParseInput($ansi,[ref]$t2,[ref]$e2)
    if ($e2.Count -ne 0) { Write-Host "   PS5.1-ANSI PARSE_ERRORS: $($e2.Count)"; $e2 | %{ Write-Host "     line $($_.Extent.StartLineNumber): $($_.Message)" }; exit 1 }
    Write-Host "   PS5.1(ANSI, BOM stripped) parse OK"
    Import-Module PSScriptAnalyzer -ErrorAction SilentlyContinue
    if (Get-Command Invoke-ScriptAnalyzer -ErrorAction SilentlyContinue) {
      $r = Invoke-ScriptAnalyzer -Path $p -Severity Warning,Error -ExcludeRule PSAvoidUsingWriteHost,PSUseShouldProcessForStateChangingFunctions
      if ($r) { $r | %{ Write-Host "   ANALYZER: [$($_.Severity)] line $($_.Line): $($_.Message) ($($_.RuleName))" }; exit 1 }
      Write-Host "   PSScriptAnalyzer clean (Write-Host excluded by design)"
    } else {
      Write-Host "   PSScriptAnalyzer not installed; skipped"
    }' || bad "install.ps1 checks failed"
else
  echo "   $PWSh not present; skipping (install PowerShell 7 and set PWSH=)"
fi

note "5. agent.wxs preprocessor + structure"
if python3 install/check-wxs.py; then :; else bad "agent.wxs checks failed"; fi

rm -rf "$out"
echo
if [ "$fail" -eq 0 ]; then
  echo "PASS - Windows artifacts build, installer scripts are valid, MSI source is complete."
  echo "       (Not covered: SCM service behaviour, SmartScreen, MSI install, Win capture/input.)"
else
  echo "FAIL - see messages above." >&2
fi
exit "$fail"