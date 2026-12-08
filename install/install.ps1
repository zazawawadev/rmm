# install.ps1 - Windows cradle installer (PRIMARY zero-prompt path).
#
#   irm https://rmm.example/install.ps1 -OutFile $env:TEMP\i.ps1
#   powershell -ExecutionPolicy Bypass -File $env:TEMP\i.ps1 -Token <TOKEN> -Server https://rmm.example
#
# Why a cradle and not "just double-click the .exe":
#   SmartScreen evaluates downloaded executables AND installers. Invoke-WebRequest
#   does NOT stamp Mark-of-the-Web on what it writes, so a binary fetched this way
#   is never submitted for a reputation check. We also Unblock-File as a belt-and-
#   braces measure. Result: zero prompts on first run.
#
# EDR caveat (2026 intel): this shape - powershell + download + unblock + service
#   create - is exactly what ClickFix looks like. Therefore:
#     * no -EncodedCommand, no iex, no base64 blobs
#     * no Run keys; service only
#     * SHA256 is verified before the binary is ever executed
#   On EDR-heavy fleets prefer the MSI (agent.wxs).
param(
    [Parameter(Mandatory = $true)][string]$Token,
    [string]$Server = "https://rmm.example",
    # Kept for CLI compatibility with documented invocations. The manifest is
    # resolved by arch, so the version is informational today; it is used by the
    # manifest publisher to name the release directory.
    [string]$Version = "latest"
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'   # much faster IWR on PS 5.1

if (-not ([Security.Principal.WindowsPrincipal] `
        [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "must run elevated (Install as SYSTEM/admin)"
}

$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
$base = $Server.TrimEnd('/')
$dir  = Join-Path $env:ProgramData 'RMM'
$exe  = Join-Path $dir 'rmm-agent.exe'
New-Item -ItemType Directory -Force -Path $dir | Out-Null

Write-Host "== RMM agent install ($arch, version=$Version)"

# --- 1. fetch manifest and verify hash ------------------------------------
$manifestUrl = "$base/install/manifest-$arch.json"
Write-Host "-- manifest: $manifestUrl"
$manifest = Invoke-RestMethod -Uri $manifestUrl -UseBasicParsing
if (-not $manifest.url -or -not $manifest.sha256) { throw "malformed manifest" }

$tmpExe = Join-Path $dir 'agent.download.exe'
Write-Host "-- downloading agent"
Invoke-WebRequest -Uri $manifest.url -OutFile $tmpExe -UseBasicParsing

$got = (Get-FileHash -Path $tmpExe -Algorithm SHA256).Hash.ToLower()
if ($got -ne $manifest.sha256.ToLower()) {
    Remove-Item $tmpExe -Force
    throw "sha256 mismatch: got $got want $($manifest.sha256)"
}
Write-Host "   sha256 ok"

# --- 2. strip Mark-of-the-Web (defence in depth; IWR already omits it) ----
Unblock-File -Path $tmpExe

# --- 3. stop an existing service, swap the binary ------------------------
$svc = Get-Service -Name 'rmm-agent' -ErrorAction SilentlyContinue
if ($svc) {
    Write-Host "-- existing install: upgrading"
    if ($svc.Status -eq 'Running') { Stop-Service -Name 'rmm-agent' -Force }
}
Move-Item -Force $tmpExe $exe

# --- 4. enroll then install the service ----------------------------------
Write-Host "-- enrolling"
& $exe -enroll-only -server $base -token $Token -state (Join-Path $dir 'agent.json')
if ($LASTEXITCODE -ne 0) { throw "enrollment failed ($LASTEXITCODE)" }

if (-not $svc) {
    Write-Host "-- installing service"
    & $exe -service install -server $base -state (Join-Path $dir 'agent.json')
    if ($LASTEXITCODE -ne 0) { throw "service install failed ($LASTEXITCODE)" }
} else {
    Start-Service -Name 'rmm-agent'
}

# --- 5. verify ------------------------------------------------------------
Start-Sleep -Seconds 2
$svc = Get-Service -Name 'rmm-agent'
if ($svc.Status -ne 'Running') { throw "service not running after install" }
Write-Host "== OK: rmm-agent running ($($svc.Status))"
Write-Host ""
Write-Host "The enrollment token has been consumed; clear it from shell history."
