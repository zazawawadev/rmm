#!/usr/bin/env bash
# e2e.sh — Phase 1 end-to-end smoke test.
#
#   enroll -> heartbeat -> long-poll task -> exec -> result
#
# Requires ~/.rmm keys from: python3 tools/rmm-token.py keygen
set -euo pipefail
cd "$(dirname "$0")"

export GOFLAGS=-mod=mod

PORT="${PORT:-18080}"
BASE="http://127.0.0.1:$PORT"
WORK="$(mktemp -d)"
STATE="$WORK/agent.json"
LOG="$WORK/server.log"

cleanup() {
  [[ -n "${SRV_PID:-}" ]] && kill "$SRV_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; echo "--- server log ---" >&2; cat "$LOG" >&2; exit 1; }

echo "== build"
go build -o "$WORK/rmm-server" ./cmd/rmm-server
go build -o "$WORK/rmm-agent"  ./cmd/rmm-agent

PUB="$(python3 tools/rmm-token.py pubkey)"
TOKEN="$(python3 tools/rmm-token.py issue --org e2e --max-devices 5 2>/dev/null)"

echo "== start server on :$PORT (store: ${RMM_DSN:+postgres}${RMM_DSN:-in-memory})"
"$WORK/rmm-server" -addr "127.0.0.1:$PORT" -token-pub "$PUB" ${RMM_DSN:+-dsn "$RMM_DSN"} 2>"$LOG" &
SRV_PID=$!
for _ in $(seq 1 50); do
  curl -fsS "$BASE/healthz" >/dev/null 2>&1 && break
  sleep 0.1
done
curl -fsS "$BASE/healthz" >/dev/null || fail "server did not start"

echo "== agent enroll only (no poll yet)"
"$WORK/rmm-agent" -server "$BASE" -token "$TOKEN" -state "$STATE" -enroll-only || fail "agent enroll"

AGENT_ID="$(python3 -c "import json;print(json.load(open('$STATE'))['agent_id'])")"
echo "   agent_id=$AGENT_ID"

echo "== state file must be 0600"
PERM="$(stat -c '%a' "$STATE")"
[[ "$PERM" == "600" ]] || fail "state perm $PERM != 600"

echo "== replay the SAME device key against the same token -> seat rejected"
# Fix a device key, enroll twice with it; the second must get 409 (seat used).
DEVPUB_HEX="$(python3 -c 'print("11"*32)')"
DEVPUB_B64="$(python3 -c 'import base64;print(base64.urlsafe_b64encode(bytes.fromhex("11"*32)).rstrip(b"=").decode())')"
ENROLL_BODY="{\"token\":\"$TOKEN\",\"device_pub_x25519\":[$(python3 -c 'print(",".join(["17"]*32))')],\"hostname\":\"e2e\",\"os\":\"linux\",\"arch\":\"amd64\",\"agent_version\":\"0.1.0\"}"
CODE1="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/v1/enroll" -H 'Content-Type: application/json' -d "$ENROLL_BODY")"
CODE2="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/v1/enroll" -H 'Content-Type: application/json' -d "$ENROLL_BODY")"
echo "   first=$CODE1 second=$CODE2"
[[ "$CODE1" == "200" ]] || fail "fixed-key enroll should succeed, got $CODE1"
[[ "$CODE2" == "409" ]] || fail "seat replay should be 409, got $CODE2"
echo "   correctly rejected"

echo "== tamper with the state HMAC key -> heartbeat must be rejected"
cp "$STATE" "$WORK/bad.json"
python3 - "$WORK/bad.json" <<'PY'
import json,sys
p=sys.argv[1]
d=json.load(open(p))
k=d["hmac_key"]
d["hmac_key"]=("A" if k[0]!="A" else "B")+k[1:]
json.dump(d,open(p,"w"))
PY
if "$WORK/rmm-agent" -server "$BASE" -state "$WORK/bad.json" -once >/dev/null 2>&1; then
  fail "bad HMAC key was accepted"
fi
echo "   correctly rejected"

echo "== queue an exec task"
PAYLOAD_B64="$(printf '%s' '{"cmd":"sh","args":["-c","echo hello-from-agent"]}' | base64 -w0)"
TASK_JSON="$(curl -fsS -X POST "$BASE/admin/api/v1/tasks" \
  -H 'Content-Type: application/json' \
  -d "{\"agent_id\":\"$AGENT_ID\",\"kind\":\"exec\",\"payload\":\"$PAYLOAD_B64\"}")" || fail "enqueue"
TASK_ID="$(python3 -c "import json,sys;print(json.load(sys.stdin)['task_ids'][0])" <<<"$TASK_JSON")"
echo "   task_id=$TASK_ID"

echo "== agent drains the queue (long-poll wakes immediately)"
"$WORK/rmm-agent" -server "$BASE" -state "$STATE" -once 2>"$WORK/agent.log" || { cat "$WORK/agent.log"; fail "agent drain"; }
cat "$WORK/agent.log"

echo "== assert result"
RES="$(curl -fsS "$BASE/admin/api/v1/results/$TASK_ID")" || { cat "$WORK/agent.log"; fail "no result recorded"; }
python3 - "$RES" <<'PY' || exit 1
import json, sys
r = json.loads(sys.argv[1])
assert r["exit_code"] == 0, r
assert "hello-from-agent" in r["stdout"], r
print("   result:", json.dumps({k: r[k] for k in ("exit_code","stdout")}))
PY

echo
echo "PASS — enroll, heartbeat, long-poll, exec and result all verified."

echo "== file_put: write a file the agent must create (parent dirs included)"
FPUT_PATH="$WORK/remote/created.txt"
FPUT_CONTENT="written-by-rmm-e2e"
FPUT_B64="$(printf '%s' "$FPUT_CONTENT" | base64 -w0)"
FPUT_PAYLOAD="$(python3 - "$FPUT_PATH" "$FPUT_B64" <<'PY'
import json,sys
print(json.dumps({"path":sys.argv[1],"content_b64":sys.argv[2],"mode":"0640"}))
PY
)"
FPUT_TASK="$(curl -fsS -X POST "$BASE/admin/api/v1/tasks" -H 'Content-Type: application/json' \
  -d "$(python3 -c 'import json,sys,base64;print(json.dumps({"agent_id":sys.argv[1],"kind":"file_put","payload":base64.b64encode(sys.argv[2].encode()).decode()}))' "$AGENT_ID" "$FPUT_PAYLOAD")")" || fail "enqueue file_put"
FPUT_ID="$(python3 -c "import json,sys;print(json.load(sys.stdin)['task_ids'][0])" <<<"$FPUT_TASK")"
"$WORK/rmm-agent" -server "$BASE" -state "$STATE" -once 2>"$WORK/agent-fput.log" || { cat "$WORK/agent-fput.log"; fail "agent file_put"; }
find "$WORK" -maxdepth 3 -type d | sort >&2
[[ -f "$FPUT_PATH" ]] || fail "file_put did not create $FPUT_PATH"
[[ "$(cat "$FPUT_PATH")" == "$FPUT_CONTENT" ]] || fail "file_put content mismatch: $(cat "$FPUT_PATH")"
PERM="$(stat -c '%a' "$FPUT_PATH")"
[[ "$PERM" == "640" ]] || fail "file_put mode $PERM != 640"
echo "   created $FPUT_PATH ($PERM) ok"

echo "== file_get: read it back, result Stdout is base64"
FGET_PAYLOAD="$(python3 -c 'import json,sys;print(json.dumps({"path":sys.argv[1]}))' "$FPUT_PATH")"
FGET_TASK="$(curl -fsS -X POST "$BASE/admin/api/v1/tasks" -H 'Content-Type: application/json' \
  -d "$(python3 -c 'import json,sys,base64;print(json.dumps({"agent_id":sys.argv[1],"kind":"file_get","payload":base64.b64encode(sys.argv[2].encode()).decode()}))' "$AGENT_ID" "$FGET_PAYLOAD")")" || fail "enqueue file_get"
FGET_ID="$(python3 -c "import json,sys;print(json.load(sys.stdin)['task_ids'][0])" <<<"$FGET_TASK")"
"$WORK/rmm-agent" -server "$BASE" -state "$STATE" -once 2>"$WORK/agent-fget.log" || { cat "$WORK/agent-fget.log"; fail "agent file_get"; }
FGET_RES="$(curl -fsS "$BASE/admin/api/v1/results/$FGET_ID")" || fail "no file_get result"
python3 - "$FGET_RES" "$FPUT_CONTENT" <<'PY' || exit 1
import base64, json, sys
r = json.loads(sys.argv[1])
assert r["exit_code"] == 0, r
assert base64.b64decode(r["stdout"]).decode() == sys.argv[2], r
print("   file_get round-trip ok")
PY

echo
echo "PASS — enroll, heartbeat, long-poll, exec, file_put, file_get verified."
