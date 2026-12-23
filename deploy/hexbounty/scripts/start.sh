#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"

if [[ ! -f "$DEPLOY_DIR/.env" ]]; then
    "$SCRIPT_DIR/init-env.sh"
fi

"$SCRIPT_DIR/preflight.sh"
source "$SCRIPT_DIR/common.sh"

compose build app
compose up -d --wait --wait-timeout 300
compose ps
"$SCRIPT_DIR/healthcheck.sh"
