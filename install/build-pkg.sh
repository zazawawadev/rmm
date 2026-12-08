#!/usr/bin/env bash
# build-pkg.sh — macOS .pkg installer (Phase 3). Run ON macOS.
#
#   ./build-pkg.sh --version 0.2.0 --server https://rmm.example --token <TOKEN>
#
# Produces dist/RMM-Agent-<version>.pkg
#
# Why a .pkg and not a bare .app/.binary:
#   Sequoia removed the right-click -> Open bypass. A quarantined unsigned binary
#   needs System Settings -> Privacy & Security -> "Open Anyway" (2+ clicks).
#   Installer.app is Apple-signed, and this package's postinstall strips the
#   quarantine attribute from everything it drops, so Gatekeeper never evaluates
#   the payload. That is the zero-click install path.
set -euo pipefail

VERSION=""; SERVER=""; TOKEN=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --server)  SERVER="$2"; shift 2 ;;
    --token)   TOKEN="$2"; shift 2 ;;
    *) echo "unknown arg $1" >&2; exit 1 ;;
  esac
done
[[ -n "$VERSION" && -n "$SERVER" && -n "$TOKEN" ]] || {
  echo "usage: $0 --version X --server URL --token T" >&2; exit 1; }

command -v pkgbuild >/dev/null || { echo "must run on macOS" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# --- payload layout -------------------------------------------------------
ROOT="$WORK/root"
mkdir -p "$ROOT/usr/local/bin" "$ROOT/Library/LaunchDaemons"

cp "dist/$VERSION/rmm-agent-darwin-$(uname -m | sed 's/x86_64/amd64/;s/arm64/arm64/')" \
   "$ROOT/usr/local/bin/rmm-agent"
chmod 0755 "$ROOT/usr/local/bin/rmm-agent"

cat > "$ROOT/Library/LaunchDaemons/com.rmm.agent.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.rmm.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/rmm-agent</string>
    <string>-server</string><string>${SERVER}</string>
    <string>-state</string><string>/Library/Application Support/RMM/agent.json</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ProcessType</key><string>Background</string>
</dict>
</plist>
PLIST

# --- postinstall ----------------------------------------------------------
# This is the security-critical file. It runs as root, enrolls, strips the
# quarantine flag, and loads the daemon. Keep it committed and reviewed.
mkdir -p "$WORK/scripts"
cat > "$WORK/scripts/postinstall" <<'POST'
#!/bin/bash
set -euo pipefail
SERVER="__SERVER__"
TOKEN="__TOKEN__"

STATE="/Library/Application Support/RMM"
mkdir -p "$STATE"
chmod 0700 "$STATE"

# 1. CRITICAL: strip Gatekeeper quarantine from everything we installed.
#    Without this, Sequoia blocks the binary on first launch.
/usr/bin/xattr -dr com.apple.quarantine /usr/local/bin/rmm-agent || true

# 2. Enroll (consumes the single-use token).
/usr/local/bin/rmm-agent -enroll-only -server "$SERVER" -token "$TOKEN" -state "$STATE/agent.json"

# 3. Load the daemon.
/bin/launchctl bootout system /Library/LaunchDaemons/com.rmm.agent.plist 2>/dev/null || true
/bin/launchctl bootstrap system /Library/LaunchDaemons/com.rmm.agent.plist

exit 0
POST
sed -i '' "s|__SERVER__|$SERVER|;s|__TOKEN__|$TOKEN|" "$WORK/scripts/postinstall"
chmod 0755 "$WORK/scripts/postinstall"

# --- build ----------------------------------------------------------------
OUT="dist/RMM-Agent-$VERSION.pkg"
pkgbuild --root "$ROOT" \
         --scripts "$WORK/scripts" \
         --identifier com.rmm.agent \
         --version "$VERSION" \
         --install-location / \
         "$WORK/component.pkg"

productbuild --package "$WORK/component.pkg" "$OUT"

echo "built $OUT"
echo "NOTE: unsigned. Ship as-is for managed/unenrolled Macs that trust the source,"
echo "      or sign+notarize for public distribution (Developer ID required)."
