#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"
ENV_FILE="$DEPLOY_DIR/.env"
EXAMPLE_FILE="$DEPLOY_DIR/.env.example"

if [[ -e "$ENV_FILE" ]]; then
    chmod 600 "$ENV_FILE"
    exit 0
fi

umask 077
cp -- "$EXAMPLE_FILE" "$ENV_FILE"

postgres_password="$(openssl rand -hex 32)"
cookie_salt="$(openssl rand -hex 32)"
scraper_password="$(openssl rand -hex 24)"

sed -i \
    -e "s/^HEXB_POSTGRES_PASSWORD=.*/HEXB_POSTGRES_PASSWORD=${postgres_password}/" \
    -e "s/^COOKIE_SIGNING_SALT=.*/COOKIE_SIGNING_SALT=${cookie_salt}/" \
    -e "s/^LOCAL_SCRAPER_PASSWORD=.*/LOCAL_SCRAPER_PASSWORD=${scraper_password}/" \
    "$ENV_FILE"

chmod 600 "$ENV_FILE"
echo "Created $ENV_FILE with local-only generated secrets (values were not printed)."
