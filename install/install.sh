#!/usr/bin/env bash
# install.sh — Linux one-click installer (D13/D17).
#
# Usage (the "one click"):
#     curl -fsSL https://rmm.example/install.sh | sudo bash -s -- --token <TOKEN>
#
# What it does:
#   1. detects arch (amd64/arm64)
#   2. downloads the signed agent + verifies its SHA256 against a manifest
#   3. enrolls (consuming the single-use token)
#   4. installs and starts the systemd service
#
# Design constraints from the build plan:
#   - idempotent: re-running upgrades instead of duplicating
#   - outbound-only: no inbound ports opened
#   - no curl|bash of unverified bytes: hash is checked before execution
set -euo pipefail

SERVER="${RMM_SERVER:-https://rmm.example}"
TOKEN=""
VERSION="latest"
BIN="/usr/local/bin/rmm-agent"
STATE_DIR="/var/lib/rmm"

die() { echo "error: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server)  SERVER="$2"; shift 2 ;;
    --token)   TOKEN="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[[ -n "$TOKEN" ]] || die "--token is required (issue one with tools/rmm-token.py)"
[[ $EUID -eq 0 ]] || die "must run as root (sudo)"

case "$(uname -m)" in
  x86_64)  ARCH=amd64 ;;
  aarch64) ARCH=arm64 ;;
  *) die "unsupported arch: $(uname -m)" ;;
esac

echo "== rmm install (${ARCH}, ${SERVER})"

# --- dependency -----------------------------------------------------------
command -v curl >/dev/null || die "curl required"

# --- download manifest + binary -------------------------------------------
# The manifest carries {"version","sha256","url"}. We verify SHA256 here; the
# agent additionally verifies the Ed25519 signature over the manifest at
# self-update time, so a hijacked CDN cannot persist a bad binary.
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "-- fetching manifest"
curl -fsSL "${SERVER}/install/manifest-linux-${ARCH}.json" -o "$TMP/manifest.json" \
  || die "manifest fetch failed"

python3 - "$TMP/manifest.json" "${SERVER}" <<'PY' > "$TMP/fields"
import json,sys
m=json.load(open(sys.argv[1]))
base=sys.argv[2].rstrip("/")
# `path` is relative and unsigned; `url` is absolute but may be stale. Prefer
# path so the download always comes from the server we just talked to.
loc=m.get("path") or ""
if loc.startswith("/"):
    loc=base+loc
elif not loc:
    loc=m["url"]
print(m["version"]); print(m["sha256"]); print(loc)
PY
mapfile -t F < "$TMP/fields"
WANT_VER="${F[0]}"; WANT_SHA="${F[1]}"; URL="${F[2]}"
echo "   version=$WANT_VER"

# Reuse an existing install where possible so re-running is an upgrade.
if [[ -x "$BIN" ]]; then
  CUR="$("$BIN" -version 2>/dev/null || true)"
  echo "-- existing agent: ${CUR:-unknown}"
fi

echo "-- downloading agent"
curl -fsSL "$URL" -o "$TMP/rmm-agent" || die "agent download failed"
GOT_SHA="$(sha256sum "$TMP/rmm-agent" | awk '{print $1}')"
[[ "$GOT_SHA" == "$WANT_SHA" ]] \
  || die "sha256 mismatch: got $GOT_SHA want $WANT_SHA"
echo "   sha256 ok"
chmod 0755 "$TMP/rmm-agent"

# --- install --------------------------------------------------------------
echo "-- installing to $BIN"
install -m 0755 "$TMP/rmm-agent" "$BIN"
mkdir -p "$STATE_DIR"
chmod 0700 "$STATE_DIR"

# --- enroll + service -----------------------------------------------------
# `-service install` enrolls first (consuming the token) and then writes the
# systemd unit, so the very first boot is already authenticated.
echo "-- enrolling and installing service"
"$BIN" -service install -server "$SERVER" -token "$TOKEN" -state "$STATE_DIR/agent.json"

# --- verify ---------------------------------------------------------------
echo "-- verifying"
sleep 2
if systemctl is-active --quiet rmm-agent; then
  echo "== OK: rmm-agent running"
else
  journalctl -u rmm-agent -n 20 --no-pager || true
  die "service not active"
fi
echo
echo "Remove any token material left in shell history / this command line."
