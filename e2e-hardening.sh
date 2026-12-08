#!/usr/bin/env bash
# e2e-hardening.sh — proves the rate limiting actually bites over the wire.
#
# The unit tests cover the bucket logic; this checks the HTTP surface a real
# attacker would hit: many rapid GETs to the public artifact paths must start
# returning 429, while a normal single install still succeeds.
set -euo pipefail
cd "$(dirname "$0")"

PORT="${PORT:-18111}"
BASE="http://127.0.0.1:$PORT"
WORK="$(mktemp -d)"
SRV_PID=""
PASS=0
FAILS=0

cleanup() {
  [[ -n "$SRV_PID" ]] && kill "$SRV_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

ok()   { echo "  ok: $*"; PASS=$((PASS+1)); }
fail() { echo "  FAIL: $*" >&2; FAILS=$((FAILS+1)); }

echo "== build + start"
go build -o "$WORK/rmm-server" ./cmd/rmm-server
[[ -f "$HOME/.rmm/token_ed25519.priv" ]] || python3 tools/rmm-token.py keygen
PUB="$(python3 tools/rmm-token.py pubkey)"
mkdir -p "$WORK/art/install" "$WORK/art/0.2.0"
echo '#!/bin/sh' > "$WORK/art/install/install.sh"
head -c 4096 /dev/urandom > "$WORK/art/0.2.0/rmm-agent-linux-amd64"
cat > "$WORK/art/0.2.0/manifest-linux-amd64.json" <<'JSON'
{"os":"linux","arch":"amd64","version":"0.2.0","sha256":"00","path":"/dl/rmm-agent-linux-amd64"}
JSON

"$WORK/rmm-server" -addr "127.0.0.1:$PORT" -token-pub "$PUB" \
  -artifact-dir "$WORK/art" >"$WORK/srv.log" 2>&1 &
SRV_PID=$!
for _ in $(seq 1 50); do curl -fsS "$BASE/healthz" >/dev/null 2>&1 && break; sleep 0.2; done
curl -fsS "$BASE/healthz" >/dev/null || { cat "$WORK/srv.log"; exit 1; }

echo "== download endpoint must throttle"
CODES=""
for _ in $(seq 1 20); do
  C="$(curl -s -o /dev/null -w '%{http_code}' "$BASE/dl/rmm-agent-linux-amd64")"
  CODES="$CODES$C "
done
echo "   codes: $CODES"
if echo "$CODES" | grep -q 429; then
  ok "download endpoint returned 429 under load"
else
  fail "download endpoint never throttled"
fi
# The burst was 10, so at least some early requests must have succeeded.
if echo "$CODES" | grep -q 200; then
  ok "early requests within the burst were served"
else
  fail "no request was served at all (burst too small)"
fi

echo "== 429 must carry Retry-After"
HDR="$(curl -s -D - -o /dev/null "$BASE/dl/rmm-agent-linux-amd64" | tr -d '\r' | grep -i '^retry-after:' || true)"
if [[ -n "$HDR" ]]; then ok "Retry-After present ($HDR)"; else fail "429 missing Retry-After"; fi

echo "== manifest endpoint has a separate, larger budget"
# Even after hammering /dl/, /install/ must still work (independent bucket).
MCODE="$(curl -s -o /dev/null -w '%{http_code}' "$BASE/install/manifest-linux-amd64.json")"
if [[ "$MCODE" == "200" ]]; then
  ok "manifest unaffected by download throttling (separate bucket)"
else
  fail "manifest throttled too (buckets not independent): $MCODE"
fi

echo "== normal install path still works"
ICODE="$(curl -s -o /dev/null -w '%{http_code}' "$BASE/install/install.sh")"
[[ "$ICODE" == "200" ]] && ok "installer served" || fail "installer blocked: $ICODE"

echo
echo "== summary: $PASS passed, $FAILS failed"
[[ "$FAILS" -eq 0 ]] || { tail -30 "$WORK/srv.log" >&2; exit 1; }
echo "HARDENING E2E OK"
