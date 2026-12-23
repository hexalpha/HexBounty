#!/usr/bin/env bash
set -Eeuo pipefail

source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_tools
require_env_file

compose config --quiet

for name in hexbounty-app hexbounty-pgvector hexbounty-pgexporter hexbounty-scraper hexbounty-docker-proxy; do
    docker inspect "$name" >/dev/null 2>&1 || die "missing HexBounty container: $name"
done

for name in hexbounty pgvector pgexporter scraper; do
    docker inspect "$name" >/dev/null 2>&1 || die "existing deployment container disappeared: $name"
done

for volume in hexbounty-app-data hexbounty-postgres-data hexbounty-ssl hexbounty-scraper-ssl hexbounty-ollama; do
    docker volume inspect "$volume" >/dev/null 2>&1 || die "missing HexBounty volume: $volume"
done

docker network inspect hexbounty-network >/dev/null 2>&1 || die "missing HexBounty network"

if docker inspect -f '{{json .Mounts}}' hexbounty-app | grep -q 'hexbounty_'; then
    die "HexBounty app has an upstream-prefixed mount"
fi

if docker inspect -f '{{json .NetworkSettings.Networks}}' hexbounty-app | grep -q 'hexbounty-network'; then
    die "HexBounty app joined the upstream network"
fi

echo "HexBounty isolation check passed: independent containers, volumes, network, and surviving upstream containers verified."
