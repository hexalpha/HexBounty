#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
export NODE_EXTRA_CA_CERTS="$HOME/.local/share/hexbounty/phase47/lab-ca.crt"
cd "$ROOT/frontend"
node scripts/accept-kali-execution.mjs
