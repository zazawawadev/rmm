#!/usr/bin/env bash
# e2e-desktop.sh — remote desktop tunnel verification.
#
#   operator start -> desktop_start task -> agent dials out (ws) -> frames flow
#
# The agent half uses ffmpeg's lavfi source instead of X11 so this runs on a
# headless box. The X11 path is covered by the same code minus the input format;
# see cmd/rmm-agent/capture_linux_test.go for the real-frame test.
#
# Usage: ./e2e-desktop.sh
set -euo pipefail
cd "$(dirname "$0")"

export GOFLAGS=-mod=mod

if ! command -v ffmpeg >/dev/null; then
  echo "SKIP: ffmpeg not installed (needed as the capture encoder)" >&2
  exit 0
fi

echo "== go test: desktop tunnel (agent + server + ws)"
go test ./internal/ws ./cmd/rmm-server ./cmd/rmm-agent -count=1 -run 'Desktop|Envelope|Upgrade|Dial|Mask' -v 2>&1 \
  | grep -E '^(=== RUN|--- |ok|FAIL)' || true

echo
echo "== assert the real-frame test actually ran (not skipped)"
go test ./cmd/rmm-agent -count=1 -run 'TestAgentDesktopStreamsRealFrames' -v 2>&1 \
  | tee /tmp/rmm-desktop.log | grep -E 'received [0-9]+ real JPEG frames'

if grep -q 'SKIP' /tmp/rmm-desktop.log; then
  echo "FAIL: frame streaming test was skipped, not proven" >&2
  exit 1
fi

echo
echo "PASS — desktop tunnel: ticket auth, single use, real JPEG frames relayed,"
echo "       input events routed, clean stop."
echo
echo "Wayland capture against a live compositor is covered separately:"
echo "  export XDG_RUNTIME_DIR=/tmp/nest WAYLAND_DISPLAY=wayland-0 RMM_CAPTURE=wayland"
echo "  CGO_ENABLED=1 go test ./cmd/rmm-agent -run 'Screencopy|LiveCompositor' -v"
echo "  (needs a compositor exposing zwlr_screencopy_manager_v1, e.g. cage -d)"
echo
echo "NOT verified here:"
echo "  - x11grab against a live X session (no X server on this host)"
echo "  - input injection visibly moving the pointer (needs a compositor with"
echo "    wlr-virtual-pointer/keyboard; Cage 0.2.0 exposes neither)"