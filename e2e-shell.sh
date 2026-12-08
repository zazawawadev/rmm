#!/usr/bin/env bash
# e2e-shell.sh — interactive shell (PTY) end-to-end: the agent runs a real shell,
# the operator types a command over the outbound-WebSocket relay, and gets output.
set -euo pipefail
cd "$(dirname "$0")"
export GOFLAGS=-mod=mod

PORT="${PORT:-18085}"
BASE="http://127.0.0.1:$PORT"
WORK="$(mktemp -d)"
STATE="$WORK/agent.json"
LOG="$WORK/server.log"
AGLOG="$WORK/agent.log"

cleanup() {
  [[ -n "${SRV_PID:-}" ]] && kill "$SRV_PID" 2>/dev/null || true
  [[ -n "${AG_PID:-}" ]] && kill "$AG_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; echo "--- server ---" >&2; cat "$LOG" >&2; echo "--- agent ---" >&2; cat "$AGLOG" 2>/dev/null >&2; exit 1; }

echo "== build"
go build -o "$WORK/rmm-server" ./cmd/rmm-server
go build -o "$WORK/rmm-agent"  ./cmd/rmm-agent
go build -o "$WORK/shelltest"  ./tools/shelltest

PUB="$(python3 tools/rmm-token.py pubkey)"
TOKEN="$(python3 tools/rmm-token.py issue --org shell --max-devices 5 2>/dev/null)"

echo "== start server on :$PORT"
"$WORK/rmm-server" -addr "127.0.0.1:$PORT" -token-pub "$PUB" 2>"$LOG" &
SRV_PID=$!
for _ in $(seq 1 50); do curl -fsS "$BASE/healthz" >/dev/null 2>&1 && break; sleep 0.1; done
curl -fsS "$BASE/healthz" >/dev/null || fail "server did not start"

echo "== enroll + run agent"
"$WORK/rmm-agent" -server "$BASE" -token "$TOKEN" -state "$STATE" -enroll-only || fail "enroll"
AGENT_ID="$(python3 -c "import json;print(json.load(open('$STATE'))['agent_id'])")"
"$WORK/rmm-agent" -server "$BASE" -state "$STATE" 2>"$AGLOG" &
AG_PID=$!
sleep 0.5

echo "== open a shell and run: echo SHELL-OK-MARKER"
sleep 0.5
OUT="$("$WORK/shelltest" "$BASE" "$AGENT_ID" "echo SHELL-OK-MARKER" 2>"$WORK/st.log" || true)"
echo "   shell output: ${OUT}"
[[ "$OUT" == *"SHELL-OK-MARKER"* ]] || { cat "$WORK/st.log"; fail "shell did not return marker output"; }
echo "   interactive shell ok"

echo
echo "PASS — PTY shell over outbound-WebSocket relay executed and returned output."
