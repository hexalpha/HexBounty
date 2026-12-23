#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd -- "$DEPLOY_DIR/../.." && pwd)"
COMPOSE_FILE="$DEPLOY_DIR/compose.yml"
ENV_FILE="$DEPLOY_DIR/.env"

compose() {
    docker compose --project-name hexbounty --env-file "$ENV_FILE" --file "$COMPOSE_FILE" "$@"
}

die() {
    echo "hexbounty: $*" >&2
    exit 1
}

require_env_file() {
    [[ -f "$ENV_FILE" ]] || die "missing $ENV_FILE; run scripts/start.sh or copy .env.example and set secrets"
    [[ "$(stat -c '%a' "$ENV_FILE")" == "600" ]] || die "$ENV_FILE must have mode 0600"
}

require_tools() {
    command -v docker >/dev/null || die "docker is required"
    docker compose version >/dev/null || die "docker compose is required"
}
