#!/usr/bin/env bash
set -Eeuo pipefail

source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_tools
require_env_file
compose restart app
compose ps
"$SCRIPT_DIR/healthcheck.sh"
