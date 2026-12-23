#!/bin/sh
set -eu

docker compose config --quiet

container_id="$(docker compose ps -q hexbounty)"
if [ -z "$container_id" ]; then
    printf '%s\n' "Compose configuration is valid, but the hexbounty service is not running; container connectivity was not tested." >&2
    exit 2
fi

if ! docker exec "$container_id" /bin/sh -ec '
    test -n "${LLM_SERVER_URL:-}"
    test -n "${LLM_SERVER_KEY:-}"
    test "${LLM_SERVER_MODEL:-}" = "glm-47-flash"
    test "${LLM_SERVER_CONFIG_PATH:-}" = "/opt/hexbounty/conf/custom.provider.yml"
    test -r "$LLM_SERVER_CONFIG_PATH"
    command -v wget >/dev/null 2>&1
    wget -T 30 -q -O /dev/null \
        --header="Authorization: Bearer $LLM_SERVER_KEY" \
        "${LLM_SERVER_URL%/}/models"
' >/dev/null 2>&1; then
    printf '%s\n' "GLM readiness check failed inside the hexbounty container. Check the configured URL, key, mounted provider file, container route, and API /models response; credential values were not printed." >&2
    exit 1
fi

printf '%s\n' "PASS: Compose configuration and authenticated /models connectivity from the running hexbounty container."
