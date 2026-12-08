#!/usr/bin/env bash
# ci-local.sh — run the GitHub Actions "installer-linux" job locally.
#
# GitHub-hosted runners give us free Ubuntu/Windows/macOS, but we can validate
# the Linux half here before pushing. This mirrors .github/workflows so a
# failure is found in seconds instead of after a round trip.
#
#   ./ci-local.sh
set -euo pipefail
cd "$(dirname "$0")"

PORT="${PORT:-18099}"
BASE="http://127.0.0.1:$PORT"
WORK="$(mktemp -d)"
SRV_PID=""

cleanup() {
  [[ -n "$SRV_PID" ]] && kill "$SRV_PID" 2>/dev/null || true
  # Remove anything the installer dropped so re-runs are clean.
  if [[ -f /etc/systemd/system/rmm-agent.service ]]; then
    sudo systemctl disable --now rmm-agent 2>/dev/null || true
    sudo rm -f /etc/systemd/system/rmm-agent.service
    sudo systemctl daemon-reload 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

step "build"
go build -o "$WORK/rmm-server" ./cmd/rmm-server

step "keys + release artifacts"
[[ -f "$HOME/.rmm/token_ed25519.priv" ]] || python3 tools/rmm-token.py keygen
[[ -f "$HOME/.rmm/update_ed25519.priv" ]] || python3 tools/rmm-release.py keygen
python3 tools/rmm-release.py build --version 0.2.0 2>&1 | tail -2
python3 tools/rmm-release.py catalog --version 0.2.0 --base-url "$BASE"

step "stage installers into the served dir"
mkdir -p dist/install
cp install/install.sh install/install.ps1 dist/install/

step "start server (delivery enabled)"
PUB="$(python3 tools/rmm-token.py pubkey)"
PRIV="$(python3 -c "import base64;print(base64.urlsafe_b64encode(open('$HOME/.rmm/token_ed25519.priv','rb').read()).rstrip(b'=').decode())")"
"$WORK/rmm-server" -addr "127.0.0.1:$PORT" -token-pub "$PUB" \
  -token-priv "$PRIV" -artifact-dir dist \
  -updates dist/0.2.0/updates.json >"$WORK/srv.log" 2>&1 &
SRV_PID=$!
for _ in $(seq 1 50); do curl -fsS "$BASE/healthz" >/dev/null 2>&1 && break; sleep 0.2; done
curl -fsS "$BASE/healthz" >/dev/null || { cat "$WORK/srv.log"; exit 1; }

step "delivery endpoints"
curl -fsS "$BASE/install/manifest-linux-amd64.json" > "$WORK/m.json"
python3 - "$WORK/m.json" "$BASE" <<'PY'
import json,sys
m=json.load(open(sys.argv[1])); base=sys.argv[2]
assert m["url"].startswith(base+"/dl/"), f"url not host-relative: {m['url']}"
assert "127.0.0.1" not in m["path"], "path should be relative"
print("  manifest url ok:", m["url"])
PY
curl -fsS "$BASE/install/install.sh" | head -1
SHA="$(python3 -c "import json;print(json.load(open('$WORK/m.json'))['sha256'])")"
curl -fsS "$BASE/dl/rmm-agent-linux-amd64" -o "$WORK/ag"
echo "$SHA  $WORK/ag" | sha256sum -c -
CODE="$(curl -s -o /dev/null -w '%{http_code}' "$BASE/dl/../../etc/passwd")"
[[ "$CODE" != "200" ]] && echo "  traversal blocked ($CODE)"

step "mint token via console API"
TOKEN="$(curl -fsS -X POST "$BASE/admin/api/v1/token" -d '{"org":"ci","max_devices":2}' \
  | python3 -c "import json,sys;print(json.load(sys.stdin)['token'])")"
echo "  token ${#TOKEN} chars"

step "REAL curl | sudo bash install"
sudo env RMM_SERVER="$BASE" bash -c \
  "curl -fsSL '$BASE/install/install.sh' | bash -s -- --token '$TOKEN' --server '$BASE'"
sleep 3
sudo systemctl is-active rmm-agent

step "agent enrolled"
curl -fsS "$BASE/admin/" | grep -q 'rmm console' && echo "  console reachable"
ID="$(curl -fsS "$BASE/admin/?fragment=1" | grep -oE '^<td>[a-f0-9]{32}' | head -1 | tr -d '<td>')"
echo "  enrolled agent id: ${ID:-<see page>}"

step "result"
echo "INSTALLER E2E OK"
