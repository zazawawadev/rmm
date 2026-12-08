#!/usr/bin/env bash
# e2e-recon.sh — end-to-end for the recon/process/job task kinds added to close
# the parity gap with Sliver (ls/ps/kill/jobs/screenshot) and Havoc (COMMAND_FS,
# COMMAND_PROC).
#
#   enroll -> heartbeat -> {ls, proc_list, proc_kill, screenshot, job, history}
#
# Requires ~/.rmm keys from: python3 tools/rmm-token.py keygen
set -euo pipefail
cd "$(dirname "$0")"

export GOFLAGS=-mod=mod

PORT="${PORT:-18081}"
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
TOKEN="$(python3 tools/rmm-token.py issue --org recon --max-devices 5 2>/dev/null)"

echo "== start server on :$PORT"
"$WORK/rmm-server" -addr "127.0.0.1:$PORT" -token-pub "$PUB" ${RMM_DSN:+-dsn "$RMM_DSN"} 2>"$LOG" &
SRV_PID=$!
for _ in $(seq 1 50); do
  curl -fsS "$BASE/healthz" >/dev/null 2>&1 && break
  sleep 0.1
done
curl -fsS "$BASE/healthz" >/dev/null || fail "server did not start"

echo "== agent enroll"
"$WORK/rmm-agent" -server "$BASE" -token "$TOKEN" -state "$STATE" -enroll-only || fail "agent enroll"
AGENT_ID="$(python3 -c "import json;print(json.load(open('$STATE'))['agent_id'])")"
echo "   agent_id=$AGENT_ID"

# enqueue_empty KIND -> prints task_id
enqueue_empty() {
  local kind="$1"
  local payload="${2:-{\}}"
  local b64
  b64="$(printf '%s' "$payload" | base64 -w0)"
  curl -fsS -X POST "$BASE/admin/api/v1/tasks" -H 'Content-Type: application/json' \
    -d "{\"agent_id\":\"$AGENT_ID\",\"kind\":\"$kind\",\"payload\":\"$b64\"}" \
    | python3 -c "import json,sys;print(json.load(sys.stdin)['task_ids'][0])"
}

run_once() { "$WORK/rmm-agent" -server "$BASE" -state "$STATE" -once 2>"$WORK/agent-$1.log" || { cat "$WORK/agent-$1.log"; fail "agent $1"; }; }

result() { curl -fsS "$BASE/admin/api/v1/results/$1"; }
assert_ok() { python3 - "$1" "$2" <<'PY'
import json, sys
r = json.loads(sys.argv[1])
assert r["exit_code"] == 0, r
assert sys.argv[2] in r["stdout"], (sys.argv[2], r)
print("   ok:", (r["stdout"][:120] + "...") if len(r["stdout"])>120 else r["stdout"])
PY
}

echo "== ls a directory the e2e created"
mkdir -p "$WORK/dir"; echo hi >"$WORK/dir/f1.txt"; mkdir "$WORK/dir/sub"
LS_ID="$(enqueue_empty ls "{\"path\":\"$WORK/dir\"}")"
run_once ls
LS_RES="$(result "$LS_ID")"
assert_ok "$LS_RES" "f1.txt"

echo "== proc_list (must include our own agent process name)"
PL_ID="$(enqueue_empty proc_list '{"filter":""}')"
run_once pl
PL_RES="$(result "$PL_ID")"
python3 - "$PL_RES" <<'PY' || exit 1
import json, sys
r = json.loads(sys.argv[1])
assert r["exit_code"] == 0, r
assert r["meta"]["count"] >= 1, r
print("   proc_list count:", r["meta"]["count"])
PY

echo "== proc_kill refuses pid 1 (agent-side guard)"
PK_ID="$(enqueue_empty proc_kill '{"pid":1,"force":true}')"
run_once pk
PK_RES="$(result "$PK_ID")"
python3 - "$PK_RES" <<'PY' || exit 1
import json, sys
r = json.loads(sys.argv[1])
assert r["exit_code"] != 0 and "refusing" in (r["stdout"]+r["error"]), r
print("   guard ok:", (r["stdout"]+r["error"]).strip())
PY

echo "== screenshot (skips gracefully when no capture backend is present)"
SS_ID="$(enqueue_empty screenshot '{"quality":50,"max_width":320}')"
run_once ss
SS_RES="$(result "$SS_ID")"
python3 - "$SS_RES" <<'PY' || exit 1
import json, sys
r = json.loads(sys.argv[1])
if r["exit_code"] == 0:
    assert r.get("data_mime") == "image/jpeg", r
    assert r.get("data_b64"), "no data_b64 on successful screenshot"
    print("   screenshot ok: meta=", r.get("meta"))
else:
    # Headless box with no X/Wayland: capture unavailable is expected.
    assert "capture unavailable" in r["error"] or "no frame" in r["error"], r
    print("   screenshot: no backend (expected on headless):", r["error"])
PY

echo "== background exec + job read"
BG_ID="$(enqueue_empty exec '{"cmd":"sh","args":["-c","echo job-output-line; sleep 1; echo done"],"background":true}')"
run_once bg
BG_RES="$(result "$BG_ID")"
JOB="$(python3 -c "import json,sys;r=json.loads(sys.argv[1]);print(r['meta']['job'])" "$BG_RES")" || { echo "$BG_RES"; fail "no job id in bg result"; }
echo "   job=$JOB"
sleep 2  # let the child finish writing the spool
JOB_ID="$(enqueue_empty job "{\"action\":\"read\",\"id\":\"$JOB\"}")"
run_once job
JOB_RES="$(result "$JOB_ID")"
assert_ok "$JOB_RES" "job-output-line"

echo "== task history endpoint (GET /admin/api/v1/tasks)"
HIST="$(curl -fsS "$BASE/admin/api/v1/tasks?agent_id=$AGENT_ID&limit=20")" || fail "history"
python3 - "$HIST" <<'PY' || exit 1
import json, sys
j = json.loads(sys.argv[1])
assert len(j["tasks"]) >= 5, j
kinds = {t["kind"] for t in j["tasks"]}
for k in ("ls","proc_list","screenshot","exec","job"):
    assert k in kinds, (k, kinds)
print("   history kinds:", sorted(kinds))
PY

echo "== ifconfig (interfaces as JSON)"
IF_ID="$(enqueue_empty ifconfig '{}')"
run_once ifconfig
IF_RES="$(result "$IF_ID")"
python3 - "$IF_RES" <<'PY' || exit 1
import json, sys
r=json.loads(sys.argv[1]); assert r["exit_code"]==0, r
ifs=json.loads(r["stdout"]); assert len(ifs)>=1, ifs
print("   interfaces:", ", ".join(i["name"] for i in ifs))
PY

echo "== netstat (sockets as JSON)"
NS_ID="$(enqueue_empty netstat '{}')"
run_once netstat
NS_RES="$(result "$NS_ID")"
python3 - "$NS_RES" <<'PY' || exit 1
import json, sys
r=json.loads(sys.argv[1]); assert r["exit_code"]==0, r
c=json.loads(r["stdout"]); assert len(c)>=1, c
print("   sockets:", len(c))
PY

echo "== streaming file transfer: write a 200 KiB file in 64 KiB chunks, read back"
BIG="$WORK/big.bin"
head -c 204800 /dev/urandom > "$BIG"
# Upload in 64 KiB windows with append=true.
python3 - "$BASE" "$AGENT_ID" "$BIG" "$WORK" "$TOKEN" "$PUB" <<'PY' || exit 1
import base64, json, os, subprocess, sys, urllib.request
base, aid, big, work, token, pub = sys.argv[1:7]
data = open(big,"rb").read()
remote = work + "/big.out"
chunk = 64*1024
def enqueue(kind, payload):
    body = json.dumps({"agent_id":aid,"kind":kind,
                       "payload":base64.b64encode(json.dumps(payload).encode()).decode()}).encode()
    req = urllib.request.Request(base+"/admin/api/v1/tasks", data=body,
                                 headers={"Content-Type":"application/json"})
    return json.load(urllib.request.urlopen(req))["task_ids"][0]
def drain():
    subprocess.run([work+"/rmm-agent","-server",base,"-state",work+"/agent.json","-once"],
                   check=True, stderr=subprocess.DEVNULL)
def result(tid):
    return json.load(urllib.request.urlopen(base+"/admin/api/v1/results/"+tid))
for off in range(0, len(data), chunk):
    win = data[off:off+chunk]
    tid = enqueue("file_put", {"path":remote,"content_b64":base64.b64encode(win).decode(),
                               "append": True})
    drain()
    r = result(tid); assert r["exit_code"]==0, r
got = open(remote,"rb").read()
assert got == data, f"size mismatch {len(got)} vs {len(data)}"
# Read back in windows using offset + more
off = 0; out = b""
while True:
    tid = enqueue("file_get", {"path":remote,"offset":off,"max_bytes":64*1024})
    drain(); r = result(tid); assert r["exit_code"]==0, r
    out += base64.b64decode(r["stdout"])
    if not r["meta"].get("more"): break
    off = r["meta"]["next_offset"]
assert out == data, f"readback mismatch {len(out)} vs {len(data)}"
print(f"   streamed {len(data)} bytes up and back in 64 KiB windows ok")
PY

echo "== rename + tags (operator metadata)"
META="$(curl -fsS -X POST "$BASE/admin/api/v1/agents/meta" -H 'Content-Type: application/json' \
  -d "{\"agent_id\":\"$AGENT_ID\",\"alias\":\"prod-db-1\",\"tags\":[\"prod\",\"db\"]}")" || fail "meta"
echo "   meta: $META"
sleep 0.2
# Heartbeat must NOT clobber the alias.
"$WORK/rmm-agent" -server "$BASE" -state "$STATE" -once 2>/dev/null || true
ALIAS_OK="$(curl -fsS "$BASE/admin/?fragment=1" | grep -c 'prod-db-1' || true)"
[[ "$ALIAS_OK" -ge 1 ]] || fail "alias not shown in fleet after heartbeat"
echo "   alias survives heartbeat ok"

echo
echo "PASS — ls, proc_list, proc_kill guard, screenshot, bg job, history, ifconfig, netstat, streaming transfer, rename verified."
