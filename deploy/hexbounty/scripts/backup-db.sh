#!/usr/bin/env bash
set -Eeuo pipefail

source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_tools
require_env_file

mkdir -p "$DEPLOY_DIR/backups"
chmod 700 "$DEPLOY_DIR/backups"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
backup="$DEPLOY_DIR/backups/hexbounty-${timestamp}.sql"

set -a
source "$ENV_FILE"
set +a
compose exec -T pgvector env PGPASSWORD="$HEXB_POSTGRES_PASSWORD" \
    pg_dump --clean --if-exists --no-owner --no-privileges \
    --username "$HEXB_POSTGRES_USER" --dbname "$HEXB_POSTGRES_DB" >"$backup"
chmod 600 "$backup"
echo "Created HexBounty database backup: $backup"
