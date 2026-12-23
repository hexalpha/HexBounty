#!/usr/bin/env bash
set -Eeuo pipefail

source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_tools
require_env_file

curl --fail --silent --show-error --insecure \
    "https://127.0.0.1:${HEXB_BACKEND_PORT:-8543}/api/v1/info" \
    -o /dev/null

status="$(compose ps --all --format json)"
STATUS_JSON="$status" python3 - <<'PY'
import json
import os
import sys

rows = [json.loads(line) for line in os.environ["STATUS_JSON"].splitlines() if line.strip()]
bad = []
for row in rows:
    service = row.get("Service", "unknown")
    state = row.get("State", "unknown")
    health = row.get("Health", "")
    if state != "running":
        bad.append(f"{service}: state={state}")
    elif health and health != "healthy":
        bad.append(f"{service}: health={health}")
if not rows:
    bad.append("no HexBounty services found")
if bad:
    print("; ".join(bad), file=sys.stderr)
    sys.exit(1)
PY
echo "HexBounty health check passed: backend responded and required services are running."
