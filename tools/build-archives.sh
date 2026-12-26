#!/usr/bin/env bash
# Build into a new directory. CI runs this same packaging path without publishing.
set -euo pipefail
version=${1:?version required}
out=${2:-dist}
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9a-zA-Z.+-]+)?$ ]]; then
  echo "Expected a numeric version with an optional prerelease or build label" >&2
  exit 2
fi
mkdir -- "$out"
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
for target in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64; do
  os=${target%/*}
  arch=${target#*/}
  bin=fencectl
  if [[ "$os" == windows ]]; then bin=fencectl.exe; fi
  name="fencectl_${version}_${os}_${arch}"
  GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/pineandpeat/fencectl/internal/cli.Version=$version" \
    -o "$scratch/$bin" ./cmd/fencectl
  if [[ "$os" == windows ]]; then
    zip -qj "$out/$name.zip" "$scratch/$bin"
    test "$(unzip -Z1 "$out/$name.zip")" = "$bin"
    unzip -p "$out/$name.zip" "$bin" > "$scratch/extracted"
  else
    tar -czf "$out/$name.tar.gz" -C "$scratch" "$bin"
    test "$(tar -tzf "$out/$name.tar.gz")" = "$bin"
    tar -xOzf "$out/$name.tar.gz" "$bin" > "$scratch/extracted"
  fi
  cmp "$scratch/$bin" "$scratch/extracted"
  meta=$(go version -m "$scratch/extracted")
  grep -Fq "GOOS=$os" <<< "$meta"
  grep -Fq "GOARCH=$arch" <<< "$meta"
  grep -Fq "CGO_ENABLED=0" <<< "$meta"
  if [[ "$os/$arch" == "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" ]]; then
    chmod 700 "$scratch/extracted"
    test "$("$scratch/extracted" version)" = "fencectl $version"
    "$scratch/extracted" eval > "$scratch/evaluation"
    echo "RESULT packaged native executable ran version and public regression corpus"
  fi
  echo "RESULT archive $target one binary, identical extracted bytes and correct Go target"
done
(
  cd "$out"
  sha256sum -- *.tar.gz *.zip > checksums.txt
  test "$(wc -l < checksums.txt)" -eq 5
  sha256sum --check checksums.txt
)
