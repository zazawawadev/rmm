#!/usr/bin/env bash
# build-matrix.sh — guard against the class of bug where linux/arm64 broke
# because PtraceRegs uses different field names per architecture.
#
# A single `go build ./cmd/rmm-agent` only ever proves the HOST platform
# compiles. That is how linux/arm64 shipped broken: the amd64 register fields
# (Rip/Rsp) were hard-coded, and arm64 uses Pc/Sp.
#
# Run: ./build-matrix.sh
set -euo pipefail
cd "$(dirname "$0")"

FAIL=0
for target in \
  "linux amd64" "linux arm64" "linux riscv64" "linux ppc64le" "linux s390x" \
  "windows amd64" "darwin amd64" "darwin arm64" ; do
  set -- $target
  goos="$1"; goarch="$2"
  for bin in agent server; do
    out="/tmp/rmm-buildmatrix-${bin}-${goos}-${goarch}"
    if GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 \
         go build -o "$out" "./cmd/rmm-${bin}/" 2>/tmp/bm.err; then
      printf '  ok   %-8s %-8s %s\n' "$goos" "$goarch" "$bin"
      rm -f "$out"
    else
      printf '  FAIL %-8s %-8s %s\n' "$goos" "$goarch" "$bin"
      sed 's/^/         /' /tmp/bm.err
      FAIL=1
    fi
  done
done

if [[ "$FAIL" -ne 0 ]]; then
  echo "build matrix FAILED" >&2
  exit 1
fi
echo "build matrix OK (8 targets x 2 binaries)"
