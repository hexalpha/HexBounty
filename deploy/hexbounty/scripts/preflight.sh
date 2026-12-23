#!/usr/bin/env bash
set -Eeuo pipefail

source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/common.sh"
require_tools
require_env_file

compose config --quiet

for name in hexbounty pgvector pgexporter scraper; do
    docker container inspect "$name" >/dev/null 2>&1 || die "expected existing deployment container is missing: $name"
done

for name in hexbounty-app hexbounty-pgvector hexbounty-pgexporter hexbounty-scraper hexbounty-docker-proxy; do
    if docker container inspect "$name" >/dev/null 2>&1; then
        die "HexBounty container already exists; use status/restart rather than rerunning preflight"
    fi
done

for volume in hexbounty-app-data hexbounty-postgres-data hexbounty-ssl hexbounty-scraper-ssl hexbounty-ollama; do
    if docker volume inspect "$volume" >/dev/null 2>&1; then
        label="$(docker volume inspect -f '{{index .Labels "com.docker.compose.project"}}' "$volume" 2>/dev/null || true)"
        [[ "$label" == hexbounty ]] || die "volume collision or unmanaged existing volume: $volume"
    fi
done

if docker network inspect hexbounty-network >/dev/null 2>&1; then
    label="$(docker network inspect -f '{{index .Labels "com.docker.compose.project"}}' hexbounty-network 2>/dev/null || true)"
    [[ "$label" == hexbounty ]] || die "network collision or unmanaged existing network: hexbounty-network"
fi

for port in 8543; do
    if ss -ltnH "sport = :$port" | grep -q .; then
        die "host port $port is already listening"
    fi
done

if docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' hexbounty 2>/dev/null | grep -q "$DEPLOY_DIR"; then
    die "HexBounty deployment path unexpectedly overlaps the existing project"
fi

echo "HexBounty preflight passed: compose, names, volumes, network, port 8543, and parent-project separation checked."
