#!/usr/bin/env bash
# publish-ci.sh — push this tree to a GitHub repo so the free hosted runners
# (Ubuntu + Windows + macOS) can run .github/workflows/cross-platform.yml.
#
# Why a script: the repo is 892 MB locally, but 814 MB of that is `tools/`
# (vendored Sliver/Havoc/RustDesk binaries) which must never be published.
# This builds a clean 324 KB staging tree, adds .gitignore, and pushes.
#
# Requires: git, and a GitHub token in $GH_TOKEN with `repo` scope
# (classic PAT) or `Contents: write` (fine-grained).
#
#   GH_TOKEN=ghp_xxx ./publish-ci.sh <github-user> [repo-name]
#
# Run with DRY_RUN=1 to inspect what would be published without pushing.
set -euo pipefail
cd "$(dirname "$0")"

USER_OR_ORG="${1:-}"
REPO="${2:-rmm}"
DRY_RUN="${DRY_RUN:-0}"

if [[ -z "$USER_OR_ORG" ]]; then
  echo "usage: GH_TOKEN=... ./publish-ci.sh <github-user-or-org> [repo-name]" >&2
  exit 2
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

echo "== staging a clean tree (excluding tools/, dist/, binaries, keys)"
# NOTE: excludes for build outputs are anchored to the repo root ('/rmm-agent'),
# otherwise rsync also drops cmd/rmm-agent/ and cmd/rmm-server/ — which silently
# published a repo with no Go sources.
rsync -a \
  --exclude '.git' \
  --exclude '/tools/' \
  --exclude '/dist/' \
  --exclude '/rmm-agent' --exclude '/rmm-agent.exe' \
  --exclude '/rmm-server' --exclude '/rmm-server.exe' \
  --exclude '*.priv' --exclude '*.pub' \
  --exclude '/token_ed25519*' --exclude '/update_ed25519*' \
  --exclude '/cloudflare' --exclude '/resend' --exclude '/reloop' \
  --exclude '/proxies.txt*' --exclude '/*ips*.txt' \
  --exclude '/tmp/' \
  ./ "$STAGE/"

# tools/ holds 814 MB of vendored upstream binaries (Sliver, Havoc, RustDesk)
# that must not be published — but the two key/release helpers live there too
# and CI needs them. Copy just those.
mkdir -p "$STAGE/tools"
for f in rmm-token.py rmm-release.py; do
  if [[ -f "tools/$f" ]]; then cp "tools/$f" "$STAGE/tools/$f"; fi
done
# tools/shelltest is a small Go helper the PTY e2e builds; publish it (unlike
# the 814 MB of vendored upstream binaries alongside it).
if [[ -d tools/shelltest ]]; then
  mkdir -p "$STAGE/tools/shelltest"
  cp tools/shelltest/*.go "$STAGE/tools/shelltest/" 2>/dev/null || true
  [[ -f tools/shelltest/go.mod ]] && cp tools/shelltest/go.mod "$STAGE/tools/shelltest/"
fi

# Hard sanity gate: the Go sources MUST be present. Publishing a tree without
# them produced a CI run that could only fail with "directory not found".
for must in cmd/rmm-agent cmd/rmm-server internal go.mod go.sum; do
  if [[ ! -e "$STAGE/$must" ]]; then
    echo "refusing to publish: $must is missing from the staging tree" >&2
    exit 1
  fi
done

# Never publish a real key, even if one slipped into an unexpected place.
# Exclude this script and .gitignore: they legitimately contain the marker text.
if grep -rIl -e 'BEGIN.*PRIVATE KEY' "$STAGE" 2>/dev/null \
     | grep -vE '(publish-ci\.sh|\.gitignore)$' | head -5 | grep -q .; then
  echo "refusing to publish: a private key was found in the staging tree" >&2
  grep -rIl -e 'BEGIN.*PRIVATE KEY' "$STAGE" 2>/dev/null | grep -vE '(publish-ci\.sh|\.gitignore)$' >&2
  exit 1
fi

SIZE="$(du -sh "$STAGE" | cut -f1)"
echo "   staged size: $SIZE"
echo "   files: $(find "$STAGE" -type f | wc -l)"

if [[ "$DRY_RUN" == "1" ]]; then
  echo
  echo "DRY_RUN=1 — not creating or pushing. Contents:"
  find "$STAGE" -maxdepth 1 | sort | sed 's#^#   #'
  echo
  echo "Workflow that would run:"
  sed -n '1,30p' "$STAGE/.github/workflows/cross-platform.yml" | sed 's#^#   #'
  exit 0
fi

: "${GH_TOKEN:?set GH_TOKEN to a token with repo scope}"

echo "== creating repo $USER_OR_ORG/$REPO (public — required for free runners)"
curl -fsS -X POST https://api.github.com/user/repos \
  -H "Authorization: Bearer $GH_TOKEN" \
  -H "Accept: application/vnd.github+json" \
  -d "{\"name\":\"$REPO\",\"private\":false,\"description\":\"RMM — cross-platform agent with CI on Windows/macOS/Linux\"}" \
  >/dev/null 2>&1 || echo "   (repo may already exist — continuing)"

echo "== pushing"
git -C "$STAGE" init -q -b main
git -C "$STAGE" -c user.email=ci@local -c user.name=ci add -A
git -C "$STAGE" -c user.email=ci@local -c user.name=ci commit -qm "initial import for CI"
git -C "$STAGE" remote add origin "https://x-access-token:$GH_TOKEN@github.com/$USER_OR_ORG/$REPO.git"
git -C "$STAGE" push -u origin main --force

echo
echo "pushed. Watch the free runner matrix at:"
echo "  https://github.com/$USER_OR_ORG/$REPO/actions"
