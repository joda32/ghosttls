#!/usr/bin/env bash
#
# Build cross-platform release artifacts for ghosttls.
#
# Produces, for each target platform, a stripped static binary packaged as a
# .tar.gz (Unix) or .zip (Windows) alongside the README, plus a SHA256SUMS.txt
# covering every archive. Output lands in ./dist (override with OUT=...).
#
# Usage:
#   scripts/build-release.sh [version]
#   VERSION=v0.1.0 scripts/build-release.sh
#
set -euo pipefail

VERSION="${1:-${VERSION:-v0.2.0}}"
OUT="${OUT:-dist}"
PKG="./cmd/ghosttls"
NAME="ghosttls"

# Reproducible, dependency-free, stripped: CGO off, trimmed paths, no symbol
# table or DWARF.
LDFLAGS="-s -w"
BUILD_FLAGS=(-trimpath -ldflags "$LDFLAGS")

# target platforms: GOOS/GOARCH
PLATFORMS=(
  "linux/amd64"
  "linux/arm64"
  "darwin/amd64"
  "darwin/arm64"
  "windows/amd64"
  "windows/arm64"
)

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

rm -rf "$OUT"
mkdir -p "$OUT"

echo "Building $NAME $VERSION -> $OUT/"
for p in "${PLATFORMS[@]}"; do
  goos="${p%/*}"
  goarch="${p#*/}"
  stem="${NAME}_${VERSION}_${goos}_${goarch}"

  bin="$NAME"
  [ "$goos" = "windows" ] && bin="$NAME.exe"

  stage="$(mktemp -d)"
  echo "  $goos/$goarch"
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
    go build "${BUILD_FLAGS[@]}" -o "$stage/$bin" "$PKG"
  cp README.md "$stage/README.md"

  if [ "$goos" = "windows" ]; then
    ( cd "$stage" && zip -q "$root/$OUT/${stem}.zip" "$bin" README.md )
  else
    tar -czf "$OUT/${stem}.tar.gz" -C "$stage" "$bin" README.md
  fi
  rm -rf "$stage"
done

( cd "$OUT" && sha256sum ./* > SHA256SUMS.txt )

echo
echo "Artifacts:"
ls -la "$OUT"
echo
echo "Checksums:"
cat "$OUT/SHA256SUMS.txt"
