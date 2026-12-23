#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
BUILD_DIR="$HOME/.local/share/hexbounty/kali-execution/build"
cd "$ROOT/backend"
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w -X hexbounty/pkg/version.PackageVer=0.10.1-kali-execution-dev' -o "$BUILD_DIR/hexbounty" ./cmd/hexbounty
file "$BUILD_DIR/hexbounty" | grep -q 'statically linked'
cd "$ROOT"
docker --context rootless build -f deploy/kali-execution/Dockerfile -t local/hexbounty-candidate:kali-execution-local "$BUILD_DIR"
