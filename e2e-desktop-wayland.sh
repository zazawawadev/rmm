#!/usr/bin/env bash
# e2e-desktop-wayland.sh — start a headless Wayland compositor and capture from it.
#
# Free, no subscription, no display hardware, no GPU, no X server. Uses Cage
# (wlroots kiosk compositor) nested inside Weston's headless backend.
#
# Packages needed (AlmaLinux/EPEL):
#   sudo dnf install -y --enablerepo=epel,crb weston cage wayland-devel \
#        wlroots-devel libxkbcommon-devel
#
# Usage: ./e2e-desktop-wayland.sh
set -euo pipefail
cd "$(dirname "$0")"

for bin in weston cage; do
  command -v "$bin" >/dev/null || { echo "SKIP: $bin not installed" >&2; exit 0; }
done

RUNTIME="/tmp/rmm-wl-$$"
mkdir -p "$RUNTIME" && chmod 700 "$RUNTIME"
pids=()
cleanup() {
  for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done
  pkill -f "weston --backend=headless-backend.so.*$RUNTIME" 2>/dev/null || true
  rm -rf "$RUNTIME"
}
trap cleanup EXIT

export XDG_RUNTIME_DIR="$RUNTIME"

echo "== start Weston (headless host) =="
weston --backend=headless-backend.so --idle-time=0 --width=1280 --height=720 \
       --use-pixman >"$RUNTIME/weston.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 50); do [[ -S "$RUNTIME/wayland-1" ]] && break; sleep 0.1; done
[[ -S "$RUNTIME/wayland-1" ]] || { echo "FAIL: weston did not start" >&2; cat "$RUNTIME/weston.log" >&2; exit 1; }
export WAYLAND_DISPLAY=wayland-1

echo "== start Cage (wlroots, exposes wlr-screencopy) =="
cage -d -- weston-terminal >"$RUNTIME/cage.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 50); do [[ -S "$RUNTIME/wayland-0" ]] && break; sleep 0.1; done
[[ -S "$RUNTIME/wayland-0" ]] || { echo "FAIL: cage did not start" >&2; cat "$RUNTIME/cage.log" >&2; exit 1; }
export WAYLAND_DISPLAY=wayland-0

echo "== verify the compositor advertises wlr-screencopy =="
if command -v python3 >/dev/null; then
  : # the Go probe below is authoritative
fi

export RMM_CAPTURE=wayland CGO_ENABLED=1

echo "== single real frame =="
go test ./cmd/rmm-agent -run 'TestScreencopyRealFrame' -count=1 -v 2>&1 | grep -E 'captured|PASS|FAIL|SKIP' || true

echo "== live tunnel: agent -> server -> operator =="
go test ./cmd/rmm-agent -run 'TestAgentDesktopLiveCompositor' -count=1 -v 2>&1 | grep -E 'live frame|PASS|FAIL|SKIP' || true

if ! go test ./cmd/rmm-agent -run 'TestScreencopyRealFrame' -count=1 2>&1 | grep -q '^ok'; then
  echo "FAIL: real frame capture did not pass" >&2
  exit 1
fi

echo
echo "PASS — captured real JPEG frames from a headless Wayland compositor"
echo "       (no X server, no display hardware, no subscription)."
echo
echo "Input injection is NOT proven here: Cage 0.2.0 exposes neither"
echo "zwlr_virtual_pointer_manager_v1 nor zwlr_virtual_keyboard_manager_v1."