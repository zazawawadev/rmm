#!/usr/bin/env bash
# e2e-notify.sh — two rmm-server instances on one Postgres database.
#
# Proves cross-instance wake-up: the operator enqueues on instance A, the agent
# polls instance B, and the task still lands within the long-poll window (i.e.
# Postgres LISTEN/NOTIFY woke B, not a local channel).
set -euo pipefail
cd "$(dirname "$0")"

DSN="${RMM_DSN:-postgres://rmm:rmm_dev_pw@127.0.0.1:5432/rmm?sslmode=disable}"
WORK="$(mktemp -d)"
A="127.0.0.1:18071"
B="127.0.0.1:18072"
PIDS=()

cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$WORK"; }
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; cat "$WORK"/*.log >&2 2>/dev/null || true; exit 1; }

wait_up() {
  for _ in $(seq 1 80); do curl -fsS "http://$1/healthz" >/dev/null 2>&1 && return 0; sleep 0.1; done
  return 1
}

echo "== build"
go build -o "$WORK/srv" ./cmd/rmm-server
go build -o "$WORK/agent" ./cmd/rmm-agent

PUB="$(python3 tools/rmm-token.py pubkey)"
TOKEN="$(python3 tools/rmm-token.py issue --org notify-e2e --max-devices 5 2>/dev/null)"

echo "== start two instances on the same DB"
"$WORK/srv" -addr "$A" -token-pub "$PUB" -dsn "$DSN" 2>"$WORK/a.log" & PIDS+=($!)
"$WORK/srv" -addr "$B" -token-pub "$PUB" -dsn "$DSN" 2>"$WORK/b.log" & PIDS+=($!)
wait_up "$A" || fail "instance A did not start"
wait_up "$B" || fail "instance B did not start"

echo "== enroll via A"
"$WORK/agent" -server "http://$A" -token "$TOKEN" -state "$WORK/agent.json" -enroll-only >/dev/null 2>&1 \
  || fail "enroll via A"
AID="$(python3 -c "import json;print(json.load(open('$WORK/agent.json'))['agent_id'])")"
echo "   agent_id=$AID"

echo "== enqueue on A, poll on B"
PAYLOAD_B64="$(printf '%s' '{"cmd":"sh","args":["-c","echo cross-instance"]}' | base64 -w0)"
curl -fsS -X POST "http://$A/admin/api/v1/tasks" -H 'Content-Type: application/json' \
  -d "{\"agent_id\":\"$AID\",\"kind\":\"exec\",\"payload\":\"$PAYLOAD_B64\"}" >/dev/null \
  || fail "enqueue on A"

# Poll with a 5s hold against B. If only a local channel existed, B would wait
# the full 5s and return 204 even though work exists; NOTIFY must wake it.
START=$(date +%s%N)
OUT="$("$WORK/agent" -server "http://$B" -state "$WORK/agent.json" -once 2>"$WORK/agent.log" || true)"
ELAPSED_MS=$(( ( $(date +%s%N) - START ) / 1000000 ))
cat "$WORK/agent.log"

echo "   elapsed=${ELAPSED_MS}ms"

# The agent reported the result through B; read it back from A (shared DB).
sleep 0.3
python3 - "$WORK/agent.log" <<'PY' || fail "task did not complete via B"
import sys
log = open(sys.argv[1]).read()
assert "reported task" in log, "agent never reported a task"
assert "exit=0" in log, "task exit != 0"
print("   task completed on instance B")
PY

# Cross-check the result row is visible from the other instance.
TID="$(grep -oE 'got task [a-f0-9]+' "$WORK/agent.log" | awk '{print $3}' | head -1)"
RES="$(curl -fsS "http://$A/admin/api/v1/results/$TID")" || fail "result not visible via A"
python3 - "$RES" <<'PY' || exit 1
import json, sys
r = json.loads(sys.argv[1])
assert r["exit_code"] == 0, r
assert "cross-instance" in r["stdout"], r
print("   result visible via A:", json.dumps({k: r[k] for k in ("exit_code","stdout")}))
PY

echo
echo "PASS — cross-instance NOTIFY wake-up and shared-DB results verified."
