#!/usr/bin/env bash
# e2e-tunnel.sh — end-to-end for network tunneling: SOCKS5 proxy and port
# forwarding through the agent (Sliver portfwd/socks5, Havoc COMMAND_PIVOT).
#
#   enroll -> tunnel_start(socks5) -> use as SOCKS5 proxy
#          -> tunnel_start(portfwd) -> relay to a target via the agent
#
# Requires ~/.rmm keys from: python3 tools/rmm-token.py keygen
set -euo pipefail
cd "$(dirname "$0")"

export GOFLAGS=-mod=mod

PORT="${PORT:-18082}"
BASE="http://127.0.0.1:$PORT"
WORK="$(mktemp -d)"
STATE="$WORK/agent.json"
LOG="$WORK/server.log"
AGLOG="$WORK/agent.log"

cleanup() {
  [[ -n "${SRV_PID:-}" ]] && kill "$SRV_PID" 2>/dev/null || true
  [[ -n "${AG_PID:-}" ]] && kill "$AG_PID" 2>/dev/null || true
  [[ -n "${ECHO_PID:-}" ]] && kill "$ECHO_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; echo "--- server ---" >&2; cat "$LOG" >&2; echo "--- agent ---" >&2; cat "$AGLOG" 2>/dev/null >&2; exit 1; }

echo "== build"
go build -o "$WORK/rmm-server" ./cmd/rmm-server
go build -o "$WORK/rmm-agent"  ./cmd/rmm-agent

PUB="$(python3 tools/rmm-token.py pubkey)"
TOKEN="$(python3 tools/rmm-token.py issue --org tun --max-devices 5 2>/dev/null)"

echo "== start an HTTP echo target on 127.0.0.1:${TARGET_PORT:-19090}"
python3 - <<'PY' &
import http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers()
        self.wfile.write(b"TUNNEL-TARGET-OK")
    def log_message(self,*a): pass
socketserver.TCPServer.allow_reuse_address=True
socketserver.TCPServer(("127.0.0.1",19090),H).serve_forever()
PY
ECHO_PID=$!
sleep 0.5

echo "== start server on :$PORT"
"$WORK/rmm-server" -addr "127.0.0.1:$PORT" -token-pub "$PUB" ${RMM_DSN:+-dsn "$RMM_DSN"} 2>"$LOG" &
SRV_PID=$!
for _ in $(seq 1 50); do curl -fsS "$BASE/healthz" >/dev/null 2>&1 && break; sleep 0.1; done
curl -fsS "$BASE/healthz" >/dev/null || fail "server did not start"

echo "== enroll + run agent in the background (must keep polling for tunnel tasks)"
"$WORK/rmm-agent" -server "$BASE" -token "$TOKEN" -state "$STATE" -enroll-only || fail "enroll"
AGENT_ID="$(python3 -c "import json;print(json.load(open('$STATE'))['agent_id'])")"
echo "   agent_id=$AGENT_ID"
"$WORK/rmm-agent" -server "$BASE" -state "$STATE" 2>"$AGLOG" &
AG_PID=$!
sleep 0.5

# helper: start a tunnel, print "session local" on stdout
start_tunnel() {
  local mode="$1" target="${2:-}"
  local body
  if [[ -n "$target" ]]; then
    body="{\"agent_id\":\"$AGENT_ID\",\"mode\":\"$mode\",\"target\":\"$target\"}"
  else
    body="{\"agent_id\":\"$AGENT_ID\",\"mode\":\"$mode\"}"
  fi
  curl -fsS -X POST "$BASE/admin/api/v1/tunnel/start" -H 'Content-Type: application/json' -d "$body" \
    | python3 -c "import json,sys;j=json.load(sys.stdin);print(j['session'],j['local'])"
}

echo "== SOCKS5 tunnel: fetch the target through the agent"
read -r SOCKS_SID SOCKS_ADDR < <(start_tunnel socks5)
echo "   session=$SOCKS_SID proxy=$SOCKS_ADDR"
# The agent needs a moment to dial the tunnel after polling the task.
sleep 1.5
RESP="$(curl -s --max-time 10 --socks5-hostname "$SOCKS_ADDR" http://127.0.0.1:19090/ || true)"
echo "   socks response: ${RESP}"
[[ "$RESP" == *"TUNNEL-TARGET-OK"* ]] || fail "SOCKS5 proxy did not reach the target (got: '$RESP')"
echo "   SOCKS5 proxy ok"

echo "== portfwd tunnel: connect to the local endpoint, relayed to the agent's target"
read -r FWD_SID FWD_ADDR < <(start_tunnel portfwd 127.0.0.1:19090)
echo "   session=$FWD_SID local=$FWD_ADDR -> 127.0.0.1:19090"
sleep 1.5
RESP2="$(curl -s --max-time 10 "http://$FWD_ADDR/" || true)"
echo "   portfwd response: ${RESP2}"
[[ "$RESP2" == *"TUNNEL-TARGET-OK"* ]] || fail "portfwd did not relay to target (got: '$RESP2')"
echo "   portfwd ok"

echo "== reverse port forward (rportfwd): agent listens locally, forwards to target"
# Reverse forward is a plain task; ask the agent to listen on 127.0.0.1:19191
# and forward to the echo target (both reachable from the agent, same host).
RF_B64="$(printf '%s' '{"action":"start","listen":"127.0.0.1:19191","target":"127.0.0.1:19090"}' | base64 -w0)"
RF_ID="$(curl -fsS -X POST "$BASE/admin/api/v1/tasks" -H 'Content-Type: application/json' \
  -d "{\"agent_id\":\"$AGENT_ID\",\"kind\":\"rportfwd\",\"payload\":\"$RF_B64\"}" \
  | python3 -c "import json,sys;print(json.load(sys.stdin)['task_ids'][0])")"
sleep 1
RF_RES="$(curl -fsS "$BASE/admin/api/v1/results/$RF_ID")"
echo "   rportfwd result: $RF_RES"
python3 - "$RF_RES" <<'PY' || exit 1
import json,sys
r=json.loads(sys.argv[1])
assert r["exit_code"]==0, r
print("   rportfwd listen ok:", r["stdout"])
PY
RESP3="$(curl -s --max-time 10 http://127.0.0.1:19191/ || true)"
echo "   rportfwd response: ${RESP3}"
[[ "$RESP3" == *"TUNNEL-TARGET-OK"* ]] || fail "rportfwd did not forward (got: '$RESP3')"
echo "   rportfwd ok"

echo
echo "PASS — SOCKS5 proxy, forward port (portfwd), and reverse port forward (rportfwd) all verified through the agent."
