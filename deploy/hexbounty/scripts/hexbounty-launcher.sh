#!/usr/bin/env bash
# HEXBOUNTY_MANAGED_LAUNCHER
set -Eeuo pipefail

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly PROJECT_NAME="hexbounty"
readonly NETWORK_NAME="hexbounty-network"
readonly MODEL="hf.co/lyind/Qwen3-4B-Thinking-2507-heretic-Q4_K_M-GGUF:Q4_K_M"
readonly DASHBOARD_URL="https://127.0.0.1:8543/login"
readonly APP_URL="https://127.0.0.1:8543/api/v1/info"

REPO_ROOT=""
DEPLOY_DIR=""
LEGACY_LAUNCHER=""
ENV_FILE=""
COMPOSE_FILE=""
COMMAND="start"
OPEN_BROWSER=1
LOGS_FOLLOW=0
SUBCOMMAND=""
MAIN_ARGS=()

die() {
    printf 'HexBounty: ERROR: %s\n' "$*" >&2
    exit 1
}

note() {
    printf 'HexBounty: %s\n' "$*"
}

usage() {
    cat <<'EOF'
HexBounty — Local AI Security Platform

Usage:
  hexbounty              Start the isolated stack and open the dashboard
  hexbounty start        Start services without opening a browser
  hexbounty stop         Stop HexBounty services without deleting data
  hexbounty restart      Restart HexBounty services
  hexbounty status       Show service and model health
  hexbounty logs         Show application logs
  hexbounty doctor       Diagnose dependencies and connectivity
  hexbounty open         Open the dashboard without starting services
  hexbounty update       Review changes and request update confirmation
  hexbounty mcp start    Run the MCP stdio server (foreground, EOF stops it)
  hexbounty mcp status   Verify TLS and authenticated backend readiness
  hexbounty mcp tools    List MCP tools and backend tool availability
  hexbounty ai test      Test one compact local Heretic JSON proposal
  hexbounty help         Show this help

The command is independent of the current working directory. It only targets
the Compose project named "hexbounty" and never removes its volumes.
EOF
}

read_env() {
    local key="$1"
    [[ -r "$ENV_FILE" ]] || return 0
    awk -F= -v key="$key" '$1 == key { sub(/^[^=]*=/, ""); print; exit }' "$ENV_FILE"
}

resolve_repository() {
    local candidate
    local -a candidates=()
    [[ -n "${HEXBOUNTY_REPO_ROOT:-}" ]] && candidates+=("$HEXBOUNTY_REPO_ROOT")
    if [[ "$SCRIPT_DIR" == */deploy/hexbounty/scripts ]]; then
        candidates+=("$(cd -- "$SCRIPT_DIR/../../.." && pwd -P)")
    fi
    for candidate in "${candidates[@]}"; do
        [[ -d "$candidate" ]] || continue
        candidate="$(realpath -- "$candidate")"
        if [[ -f "$candidate/deploy/hexbounty/compose.yml" &&
            -f "$candidate/deploy/hexbounty/.env" &&
            -x "$candidate/deploy/hexbounty/scripts/hexbounty.sh" ]]; then
            REPO_ROOT="$candidate"
            DEPLOY_DIR="$REPO_ROOT/deploy/hexbounty"
            LEGACY_LAUNCHER="$DEPLOY_DIR/scripts/hexbounty.sh"
            ENV_FILE="$DEPLOY_DIR/.env"
            COMPOSE_FILE="$DEPLOY_DIR/compose.yml"
            return 0
        fi
    done
    die "could not locate the HexBounty repository; set HEXBOUNTY_REPO_ROOT"
}

docker_compose() {
    docker compose --project-name "$PROJECT_NAME" --env-file "$ENV_FILE" \
        --file "$COMPOSE_FILE" "$@"
}

require_base_files() {
    resolve_repository
    [[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || die "missing deployment environment: $ENV_FILE"
    [[ "$(stat -c '%a' "$ENV_FILE")" == "600" ]] || die "$ENV_FILE must have mode 0600"
    [[ -f "$COMPOSE_FILE" && ! -L "$COMPOSE_FILE" ]] || die "missing Compose file: $COMPOSE_FILE"
    [[ -x "$LEGACY_LAUNCHER" ]] || die "existing deployment launcher is not executable: $LEGACY_LAUNCHER"
}

require_commands() {
    local command
    for command in docker curl python3 systemctl; do
        command -v "$command" >/dev/null 2>&1 || die "required command is unavailable: $command"
    done
    docker compose version >/dev/null 2>&1 || die "Docker Compose is unavailable"
}

docker_access() {
    docker info >/dev/null 2>&1
}

reexec_with_docker_group() {
    (( EUID != 0 )) || return 1
    [[ "${HEXBOUNTY_DOCKER_REEXEC:-0}" == "1" ]] && return 1
    command -v sg >/dev/null 2>&1 || return 1
    getent group docker >/dev/null 2>&1 || return 1
    local -a quoted=()
    local arg
    for arg in "$0" "${MAIN_ARGS[@]}"; do
        printf -v arg '%q' "$arg"
        quoted+=("$arg")
    done
    HEXBOUNTY_DOCKER_REEXEC=1 exec sg docker -c "exec ${quoted[*]}"
}

ensure_docker() {
    if docker_access; then
        printf 'Docker: RUNNING\n'
        return
    fi
    reexec_with_docker_group "$@" || true

    if [[ "$(systemctl is-active docker 2>/dev/null || true)" != "active" ]]; then
        note "Docker daemon is stopped; requesting the authorized systemd start."
        if (( EUID == 0 )); then
            systemctl start docker
        elif command -v sudo >/dev/null 2>&1; then
            sudo systemctl start docker
        else
            die "Docker is stopped and sudo is unavailable"
        fi
    fi
    docker_access || die "Docker daemon is running but this user cannot access its socket; use the authorized docker group or sudo"
    printf 'Docker: RUNNING\n'
}

network_gateway() {
    docker network inspect "$NETWORK_NAME" --format '{{range .IPAM.Config}}{{.Gateway}}{{end}}' 2>/dev/null | head -n 1
}

ensure_network() {
    local gateway configured
    gateway="$(network_gateway)"
    if [[ -z "$gateway" ]]; then
        docker network create --driver bridge "$NETWORK_NAME" >/dev/null ||
            die "could not create the isolated HexBounty network"
        gateway="$(network_gateway)"
    fi
    [[ -n "$gateway" ]] || die "HexBounty network $NETWORK_NAME has no IPv4 gateway"
    configured="$(read_env HEXB_OLLAMA_SERVER_URL)"
    configured="${configured#http://}"
    configured="${configured#https://}"
    configured="${configured%%/*}"
    [[ "$configured" == "$gateway:11434" ]] ||
        die "Ollama endpoint $configured does not match the current Docker gateway ${gateway}:11434; update deployment configuration explicitly"
    printf 'Docker gateway: %s\n' "$gateway"
}

ollama_url() {
    printf 'http://%s:11434' "$(network_gateway)"
}

ollama_reachable() {
    curl --fail --silent --show-error --connect-timeout 2 --max-time 5 \
        "$(ollama_url)/api/tags" >/dev/null 2>&1
}

ensure_ollama() {
    if ! ollama_reachable; then
        if [[ "$(systemctl is-active ollama 2>/dev/null || true)" != "active" ]]; then
            note "Ollama is stopped; requesting the authorized systemd start."
            if (( EUID == 0 )); then
                systemctl start ollama
            elif command -v sudo >/dev/null 2>&1; then
                sudo systemctl start ollama
            else
                die "Ollama is stopped and sudo is unavailable"
            fi
        fi
    fi
    ollama_reachable || die "Ollama is not reachable at $(ollama_url); refusing to expose or reconfigure it"
    printf 'Ollama: RUNNING\n'
}

model_available() {
    curl --fail --silent --show-error --connect-timeout 2 --max-time 10 \
        "$(ollama_url)/api/tags" |
        HEXB_MODEL="$MODEL" python3 -c '
import json, os, sys
try:
    models = json.load(sys.stdin).get("models", [])
except (json.JSONDecodeError, AttributeError):
    raise SystemExit(1)
raise SystemExit(0 if any(item.get("name") == os.environ["HEXB_MODEL"] for item in models) else 1)
'
}

verify_model() {
    model_available || die "Heretic model is not installed locally; refusing to download it"
    printf 'Heretic LLM: AVAILABLE\n'
}

verify_inference() {
    local payload response
    payload="$(HEXB_MODEL="$MODEL" python3 -c '
import json, os
print(json.dumps({
    "model": os.environ["HEXB_MODEL"],
    "prompt": "Reply with exactly HEXBOUTY_OK.",
    "stream": False,
    "think": False,
    "keep_alive": 0,
    "options": {"num_ctx": 512, "num_predict": 8, "temperature": 0},
}))
')"
    response="$(curl --fail --silent --show-error --connect-timeout 3 --max-time 90 \
        "$(ollama_url)/api/generate" -H 'Content-Type: application/json' -d "$payload")" ||
        die "bounded Heretic inference failed"
    RESPONSE="$response" python3 -c '
import json, os, sys
try:
    result = json.loads(os.environ["RESPONSE"])
except json.JSONDecodeError:
    raise SystemExit("Ollama returned invalid JSON")
if not result.get("done"):
    raise SystemExit("Ollama did not complete the bounded request")
if not result.get("response"):
    raise SystemExit("Ollama completed without a response")
'
    printf 'Heretic inference: VERIFIED\n'
}

validate_compose() {
    docker_compose config >/dev/null || die "Compose configuration is invalid"
    printf 'Compose configuration: VALID\n'
}

wait_for_stack() {
    local deadline=$((SECONDS + 300))
    while (( SECONDS < deadline )); do
        if docker_compose ps --all --format json | python3 -c '
import json, sys
rows = [json.loads(line) for line in sys.stdin if line.strip()]
raise SystemExit(0 if rows and all(
    row.get("State") == "running" and row.get("Health", "") in ("", "healthy")
    for row in rows
) else 1)
' && curl --fail --silent --show-error --insecure --connect-timeout 3 --max-time 10 "$APP_URL" >/dev/null; then
            return
        fi
        sleep 5
    done
    docker_compose ps --all >&2 || true
    docker_compose logs --tail 80 app >&2 || true
    die "HexBounty did not become healthy within 300 seconds"
}

stack_ready() {
    docker_compose ps --all --format json | python3 -c '
import json, sys
rows = [json.loads(line) for line in sys.stdin if line.strip()]
raise SystemExit(0 if rows and all(
    row.get("State") == "running" and row.get("Health", "") in ("", "healthy")
    for row in rows
) else 1)
' &&
        curl --fail --silent --show-error --insecure --connect-timeout 3 --max-time 10 "$APP_URL" >/dev/null
}

open_dashboard() {
    (( OPEN_BROWSER == 1 )) || return 0
    [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]] || {
        note "No graphical session detected; open $DASHBOARD_URL manually"
        return 0
    }
    command -v xdg-open >/dev/null 2>&1 || {
        note "xdg-open is unavailable; open $DASHBOARD_URL manually"
        return 0
    }
    xdg-open "$DASHBOARD_URL" >/dev/null 2>&1 &
    note "Dashboard opened: $DASHBOARD_URL"
}

print_summary() {
    local tools="UNAVAILABLE"
    docker_compose exec -T app sh -lc '
        count=0
        for tool in nmap dig nslookup nuclei httpx whatweb subfinder; do
            command -v "$tool" >/dev/null 2>&1 && count=$((count + 1))
        done
        printf "%s\n" "$count"
    ' 2>/dev/null | {
        read -r count
        if [[ "$count" =~ ^[1-7]$ ]]; then
            tools="DEGRADED"
        elif [[ "$count" == "7" ]]; then
            tools="VERIFIED"
        fi
        cat <<EOF

HexBounty — Local AI Security Platform

Docker: RUNNING
Ollama: RUNNING
Heretic LLM: AVAILABLE
PostgreSQL: HEALTHY
HexBounty API: HEALTHY
Web UI: READY
Kali Tool Runner: $tools

Dashboard: $DASHBOARD_URL
Model: $MODEL
EOF
    }
}

start() {
    require_base_files
    require_commands
    ensure_docker "$@"
    ensure_network
    ensure_ollama
    verify_model
    verify_inference
    validate_compose
    if stack_ready; then
        print_summary
        open_dashboard
        return
    fi
    "$LEGACY_LAUNCHER" start --no-browser
    wait_for_stack
    print_summary
    open_dashboard
}

status() {
    require_base_files
    require_commands
    ensure_docker "$@"
    ensure_network
    if ollama_reachable; then printf 'Ollama: RUNNING\n'; else printf 'Ollama: UNAVAILABLE\n'; fi
    if model_available; then printf 'Heretic LLM: AVAILABLE\n'; else printf 'Heretic LLM: UNAVAILABLE\n'; fi
    docker_compose ps --all
    if curl --fail --silent --show-error --insecure --connect-timeout 3 --max-time 10 "$APP_URL" >/dev/null; then
        printf 'HexBounty API: HEALTHY\n'
    else
        printf 'HexBounty API: UNAVAILABLE\n'
        return 1
    fi
}

doctor() {
    require_base_files
    require_commands
    printf 'Repository: %s\n' "$REPO_ROOT"
    printf 'Environment permissions: %s\n' "$(stat -c '%a' "$ENV_FILE")"
    ensure_docker "$@"
    ensure_network
    if ollama_reachable; then printf 'Ollama bridge: REACHABLE\n'; else printf 'Ollama bridge: UNREACHABLE\n'; fi
    if model_available; then printf 'Heretic model: PRESENT\n'; else printf 'Heretic model: MISSING\n'; fi
    validate_compose
    ss -ltn '( sport = :8543 or sport = :11434 )' 2>/dev/null || true
}

update() {
    require_base_files
    note "Repository changes:"
    git -C "$REPO_ROOT" status --short
    note "No update or rebuild was performed."
    printf 'Run a reviewed update explicitly? [y/N] '
    read -r answer
    [[ "$answer" == [yY] ]] || return 0
    die "Automatic updates are intentionally not implemented; review and approve the exact operation first"
}

dispatch() {
    case "$COMMAND" in
        start) start ;;
        status) status ;;
        doctor) doctor ;;
        update) update ;;
        open) require_base_files; open_dashboard ;;
        stop|restart|logs)
            require_base_files
            require_commands
            if [[ "$COMMAND" == "logs" && "$LOGS_FOLLOW" == "1" ]]; then
                "$LEGACY_LAUNCHER" logs --follow
            else
                "$LEGACY_LAUNCHER" "$COMMAND"
            fi
            ;;
        mcp|ai)
            require_base_files
            if [[ "$COMMAND" == "ai" ]]; then SUBCOMMAND="ai-test"; fi
            exec python3 "$REPO_ROOT/integrations/hexbounty-mcp/launcher.py" "$SUBCOMMAND"
            ;;
        help) usage ;;
        *) die "unknown command: $COMMAND" ;;
    esac
}

parse_args() {
    case "${1:-}" in
        mcp|ai)
            COMMAND="$1"; SUBCOMMAND="${2:-status}"
            [[ $# -eq 2 ]] || die "use hexbounty mcp start|status|tools or hexbounty ai test"
            if [[ "$COMMAND" == "mcp" ]]; then
                [[ "$SUBCOMMAND" == "start" || "$SUBCOMMAND" == "status" || "$SUBCOMMAND" == "tools" ]] || die "invalid MCP action"
            else
                [[ "$SUBCOMMAND" == "test" ]] || die "use hexbounty ai test"
            fi
            ;;
        "") COMMAND="start" ;;
        start|stop|restart|status|logs|doctor|open|update|help|-h|--help)
            COMMAND="${1#--}"
            [[ "$COMMAND" != "-h" ]] || COMMAND="help"
            shift
            if [[ "$COMMAND" == "logs" && "${1:-}" == "--follow" ]]; then
                LOGS_FOLLOW=1
                shift
            fi
            [[ $# -eq 0 ]] || die "unexpected arguments for $COMMAND"
            ;;
        *) die "unknown command: $1 (use 'hexbounty help')" ;;
    esac
    if [[ "$COMMAND" == "start" && "${HEXBOUNTY_NO_BROWSER:-0}" == "1" ]]; then
        OPEN_BROWSER=0
    fi
}

main() {
    MAIN_ARGS=("$@")
    parse_args "$@"
    dispatch
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
