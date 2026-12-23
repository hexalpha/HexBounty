#!/usr/bin/env bash
# HEXBOUNTY_MANAGED_LAUNCHER
# This file is copied to /usr/local/bin/HexBounty by install-launcher.sh.
set -Eeuo pipefail

readonly PROJECT_NAME="hexbounty"
readonly DEFAULT_REPO_ROOT="/home/assessment-user/hexbounty/hexbounty-repo"
readonly SCRIPT_PATH="$(realpath -- "${BASH_SOURCE[0]}")"

NO_BROWSER=0
BROWSER_CHOICE="${HEXBOUNTY_BROWSER:-}"
BROWSER_PATH=""
COMMAND="start"
REBUILD=0
REPO_ROOT=""
DEPLOY_DIR=""
COMPOSE_FILE=""
COMPOSE_FILES=()
ENV_FILE=""
BACKEND_PORT="8543"
BASE_URL="https://127.0.0.1:8543"
LOGIN_URL="https://127.0.0.1:8543/login"
DASHBOARD_URL="https://127.0.0.1:8543/dashboard"

usage() {
    cat <<'EOF'
HexBounty launcher

Usage:
  sudo HexBounty [start]
  sudo HexBounty status
  sudo HexBounty stop
  sudo HexBounty restart
  sudo HexBounty logs [--follow]
  sudo HexBounty open
  sudo HexBounty --rebuild
  sudo HexBounty --help

Browser options:
  --browser NAME       Browser command (for example firefox)
  --browser-path PATH  Absolute executable path
  --no-browser         Do not open a browser
  HEXBOUNTY_BROWSER    Browser override; CLI selection takes precedence
  Otherwise: $BROWSER, xdg-open, gio open, Chrome, Chromium, Firefox, Edge.

The launcher always targets the independent Compose project named "hexbounty".
It does not remove volumes, use global Docker cleanup, or touch the upstream
deployment on port 8443.
EOF
}

die() {
    printf 'HexBounty: ERROR: %s\n' "$*" >&2
    exit 1
}

on_error() {
    local rc=$?
    (( rc == 0 )) && return 0
    printf 'HexBounty: startup failed at line %s: %s\n' "${BASH_LINENO[0]:-unknown}" "${BASH_COMMAND:-unknown}" >&2
    if (( ${#COMPOSE_FILES[@]} > 0 )) && command -v docker >/dev/null 2>&1; then
        compose ps --all >&2 || true
    fi
    exit "$rc"
}
trap on_error ERR

resolve_repo_root() {
    local candidate
    local -a candidates=()

    if [[ -n "${HEXBOUNTY_REPO_ROOT:-}" ]]; then
        candidates+=("$HEXBOUNTY_REPO_ROOT")
    fi

    if [[ "$SCRIPT_PATH" == */deploy/hexbounty/scripts/* ]]; then
        candidates+=("$(cd -- "$(dirname -- "$SCRIPT_PATH")/../../.." && pwd -P)")
    fi

    candidates+=("$DEFAULT_REPO_ROOT")

    for candidate in "${candidates[@]}"; do
        [[ -n "$candidate" && -d "$candidate" ]] || continue
        candidate="$(realpath -- "$candidate")"
        if [[ -f "$candidate/deploy/hexbounty/compose.yml" && -f "$candidate/deploy/hexbounty/.env" ]]; then
            REPO_ROOT="$candidate"
            DEPLOY_DIR="$REPO_ROOT/deploy/hexbounty"
            COMPOSE_FILE="$DEPLOY_DIR/compose.yml"
            ENV_FILE="$DEPLOY_DIR/.env"
            COMPOSE_FILES=("$COMPOSE_FILE")
            return 0
        fi
    done

    die "could not locate the HexBounty repository with deploy/hexbounty/compose.yml and .env"
}

configure_compose_files() {
    local backend
    backend="$(read_env_value HEXB_TERMINAL_BACKEND || true)"
    COMPOSE_FILES=("$COMPOSE_FILE")
    if [[ "${backend,,}" == "host-ssh" ]]; then
        COMPOSE_FILES+=("$DEPLOY_DIR/compose.host-ssh.yml")
    fi
}

require_root_or_docker_access() {
    if (( EUID != 0 )) && ! docker info >/dev/null 2>&1; then
        die "Docker access is unavailable; run with sudo or add this user to the docker group"
    fi
}

read_env_value() {
    local key="$1"
    awk -F= -v key="$key" '$1 == key { sub(/^[^=]*=/, ""); print; exit }' "$ENV_FILE"
}

configure_urls() {
    local configured_port
    configured_port="$(read_env_value HEXB_BACKEND_PORT || true)"
    [[ "$configured_port" =~ ^[0-9]+$ ]] && BACKEND_PORT="$configured_port"
    BASE_URL="https://127.0.0.1:${BACKEND_PORT}"
    LOGIN_URL="${BASE_URL}/login"
    DASHBOARD_URL="${BASE_URL}/dashboard"
}

require_files() {
    [[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || die "missing or symlinked environment file: $ENV_FILE"
    [[ "$(stat -c '%a' "$ENV_FILE")" == "600" ]] || die "$ENV_FILE must have mode 0600"
    local file
    for file in "${COMPOSE_FILES[@]}"; do
        [[ -f "$file" && ! -L "$file" ]] || die "missing or symlinked Compose file: $file"
        [[ -r "$file" ]] || die "HexBounty deployment file is not readable: $file"
    done
    [[ -r "$ENV_FILE" ]] || die "HexBounty environment file is not readable"
}

require_tools() {
    command -v docker >/dev/null 2>&1 || die "Docker is not installed"
    docker compose version >/dev/null 2>&1 || die "Docker Compose is unavailable"
}

ensure_docker_daemon() {
    if docker info >/dev/null 2>&1; then
        printf '[CHECK] Docker daemon ............ RUNNING\n'
        return 0
    fi

    if command -v systemctl >/dev/null 2>&1 && systemctl start docker >/dev/null 2>&1; then
        if docker info >/dev/null 2>&1; then
            printf '[CHECK] Docker daemon ............ STARTED\n'
            return 0
        fi
    fi

    die "Docker is installed but the daemon is unavailable; start it with: sudo systemctl start docker"
}

compose() {
    local -a file_args=()
    local file
    for file in "${COMPOSE_FILES[@]}"; do
        file_args+=(--file "$file")
    done
    docker compose --project-name "$PROJECT_NAME" --env-file "$ENV_FILE" "${file_args[@]}" "$@"
}

validate_compose_scope() {
    local config_json
    config_json="$(compose config --format json)" || die "HexBounty Compose configuration is invalid"

    CONFIG_JSON="$config_json" python3 - <<'PY'
import json
import os
import sys

cfg = json.loads(os.environ["CONFIG_JSON"])
services = cfg.get("services", {})
if not services:
    raise SystemExit("Compose configuration contains no services")

for service, spec in services.items():
    container = spec.get("container_name", "")
    if not container.startswith("hexbounty-"):
        raise SystemExit(f"service {service} has an unexpected container name")

for name, spec in cfg.get("volumes", {}).items():
    volume = spec.get("name", name)
    if not volume.startswith("hexbounty-"):
        raise SystemExit(f"volume {name} has an unexpected name")

for name, spec in cfg.get("networks", {}).items():
    network = spec.get("name", name)
    if not network.startswith("hexbounty-"):
        raise SystemExit(f"network {name} has an unexpected name")

for service, spec in services.items():
    for port in spec.get("ports", []) or []:
        host_ip = str(port.get("host_ip", ""))
        published = str(port.get("published", ""))
        if host_ip != "127.0.0.1" or published != os.environ.get("HEXB_BACKEND_PORT", "8543"):
            raise SystemExit(f"service {service} publishes an unexpected host port")
PY

    local name label
    for name in hexbounty-app hexbounty-pgvector hexbounty-pgexporter hexbounty-scraper hexbounty-docker-proxy; do
        if docker container inspect "$name" >/dev/null 2>&1; then
            label="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$name" 2>/dev/null || true)"
            [[ "$label" == "$PROJECT_NAME" ]] || die "refusing to use existing unmanaged container: $name"
        fi
    done
    for name in hexbounty-app-data hexbounty-postgres-data hexbounty-ssl hexbounty-scraper-ssl hexbounty-ollama; do
        if docker volume inspect "$name" >/dev/null 2>&1; then
            label="$(docker volume inspect -f '{{index .Labels "com.docker.compose.project"}}' "$name" 2>/dev/null || true)"
            [[ "$label" == "$PROJECT_NAME" ]] || die "refusing to use existing unmanaged volume: $name"
        fi
    done
    if docker network inspect hexbounty-network >/dev/null 2>&1; then
        label="$(docker network inspect -f '{{index .Labels "com.docker.compose.project"}}' hexbounty-network 2>/dev/null || true)"
        if [[ -z "$label" ]]; then
            local driver
            driver="$(docker network inspect -f '{{.Driver}}' hexbounty-network 2>/dev/null || true)"
            [[ "$driver" == "bridge" ]] || die "refusing to use existing unmanaged network: hexbounty-network"
        else
            [[ "$label" == "$PROJECT_NAME" ]] || die "refusing to use existing unmanaged network: hexbounty-network"
        fi
    fi

    printf '[CHECK] Configuration ............ VALID\n'
}

parent_snapshot() {
    local name id
    for name in hexbounty pgvector pgexporter scraper; do
        id="$(docker inspect -f '{{.Id}}' "$name" 2>/dev/null || true)"
        printf '%s=%s\n' "$name" "${id:-absent}"
    done
}

assert_parent_unchanged() {
    local before="$1" after
    after="$(parent_snapshot)"
    [[ "$before" == "$after" ]] || die "the unrelated parent deployment changed during HexBounty startup"
}

service_status() {
    compose ps --all
}

healthcheck() {
    local rows
    rows="$(compose ps --all --format json)"
    REQUIRED_ROWS="$rows" python3 - <<'PY'
import json
import os
import sys

rows = [json.loads(line) for line in os.environ["REQUIRED_ROWS"].splitlines() if line.strip()]
if not rows:
    raise SystemExit("no HexBounty containers are present")

bad = []
for row in rows:
    service = row.get("Service", "")
    state = row.get("State", "")
    health = row.get("Health", "")
    if state != "running":
        bad.append(f"{service}: state={state or 'unknown'}")
    elif health and health != "healthy":
        bad.append(f"{service}: health={health}")
if bad:
    raise SystemExit("; ".join(bad))
PY

    curl --fail --silent --show-error --insecure --connect-timeout 3 --max-time 10 \
        "${BASE_URL}/api/v1/info" -o /dev/null
}

is_ready() {
    healthcheck >/dev/null 2>&1
}

wait_for_ready() {
    local timeout_seconds=300
    local deadline=$((SECONDS + timeout_seconds))
    local next_message=$SECONDS

    while (( SECONDS < deadline )); do
        if is_ready; then
            printf '[READY] HexBounty is online!\n'
            return 0
        fi
        if (( SECONDS >= next_message )); then
            printf '[WAIT]  Waiting for HexBounty services... (%ss remaining)\n' "$((deadline - SECONDS))"
            next_message=$((SECONDS + 10))
        fi
        sleep 5
    done

    printf '[ERROR] HexBounty did not become ready within %ss\n' "$timeout_seconds" >&2
    compose ps --all >&2 || true
    compose logs --tail 80 app >&2 || true
    return 1
}

app_image() {
    compose config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["services"]["app"]["image"])'
}

start_stack() {
    require_tools
    require_root_or_docker_access
    ensure_docker_daemon
    configure_urls
    configure_compose_files
    require_files
    export HEXB_BACKEND_PORT="$BACKEND_PORT"

    printf '[CHECK] Project directory ........ OK\n'
    printf '[CHECK] Docker Compose ........... AVAILABLE\n'
    validate_compose_scope

    local parent_before image
    parent_before="$(parent_snapshot)"
    image="$(app_image)"
    if (( REBUILD == 1 )); then
        printf '[BUILD] Rebuilding HexBounty app from source...\n'
        compose build app
    elif ! docker image inspect "$image" >/dev/null 2>&1; then
        printf '[BUILD] Application image missing; building from source...\n'
        compose build app
    else
        printf '[CHECK] Application image ........ PRESENT\n'
    fi

    printf '[START] HexBounty services ........ STARTING\n'
    compose up -d
    assert_parent_unchanged "$parent_before"
    wait_for_ready
    service_status
    printf '\nURL: %s\n' "$LOGIN_URL"
}

desktop_open() {
    local url="$1"
    (( NO_BROWSER == 0 )) || return 0
    local user uid home runtime dbus display wayland xauthority
    local -a runner=()
    if (( EUID == 0 )); then
        user="${SUDO_USER:-}"
        if [[ -z "$user" || "$user" == root ]]; then
            printf 'Browser: no non-root desktop user. Open %s manually.\n' "$url" >&2
            return 0
        fi
        uid="$(id -u "$user")" || return 0
        home="$(getent passwd "$user" | cut -d: -f6)"
        runtime="${XDG_RUNTIME_DIR:-/run/user/$uid}"
        [[ "$runtime" != /run/user/0 ]] || runtime="/run/user/$uid"
        dbus="${DBUS_SESSION_BUS_ADDRESS:-unix:path=$runtime/bus}"
        display="${DISPLAY:-}"
        wayland="${WAYLAND_DISPLAY:-}"
        xauthority="${XAUTHORITY:-$home/.Xauthority}"
        if [[ -z "$display" && -z "$wayland" ]] && command -v loginctl >/dev/null 2>&1; then
            local session session_type
            while read -r session; do
                session_type="$(loginctl show-session "$session" -p Type --value 2>/dev/null || true)"
                if [[ "$session_type" == x11 ]]; then
                    display="$(loginctl show-session "$session" -p Display --value 2>/dev/null || true)"
                elif [[ "$session_type" == wayland && -S "$runtime/wayland-0" ]]; then
                    wayland=wayland-0
                fi
                [[ -n "$display" || -n "$wayland" ]] && break
            done < <(loginctl list-sessions --no-legend 2>/dev/null | awk -v user="$user" '$3 == user {print $1}')
        fi
        runner=(runuser -u "$user" -- env "HOME=$home" "USER=$user" "LOGNAME=$user"
            "DISPLAY=$display" "WAYLAND_DISPLAY=$wayland" "XAUTHORITY=$xauthority"
            "XDG_RUNTIME_DIR=$runtime" "DBUS_SESSION_BUS_ADDRESS=$dbus")
    fi
    # Run browser discovery and detached spawning only after dropping root.
    if ! "${runner[@]}" python3 - "$url" "$BROWSER_CHOICE" "$BROWSER_PATH" <<'PY'
import os
import shlex
import shutil
import subprocess
import sys
import tempfile

url, choice, explicit_path = sys.argv[1:]
if os.geteuid() == 0:
    print("Browser: refusing root GUI launch. Open " + url, file=sys.stderr)
    sys.exit(0)
if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
    print("Browser: no graphical session. Open " + url, file=sys.stderr)
    sys.exit(0)
candidates = []
if explicit_path:
    candidates = [[explicit_path]]
elif choice:
    try:
        candidates = [shlex.split(choice)]
    except ValueError:
        print("Browser: invalid command. Open " + url, file=sys.stderr)
        sys.exit(0)
else:
    for item in os.environ.get("BROWSER", "").split(":"):
        if item:
            try:
                candidates.append(shlex.split(item))
            except ValueError:
                print("Browser: malformed BROWSER entry ignored.", file=sys.stderr)
    candidates += [[x] for x in ("xdg-open", "gio", "google-chrome",
                                 "chromium", "chromium-browser", "firefox",
                                 "microsoft-edge")]
for argv in candidates:
    if not argv:
        continue
    executable = shutil.which(argv[0])
    if not executable:
        print("Browser: executable unavailable: " + argv[0], file=sys.stderr)
        continue
    argv[0] = executable
    if os.path.basename(executable) == "gio" and len(argv) == 1:
        argv.append("open")
    if "%s" in argv:
        argv = [url if arg == "%s" else arg for arg in argv]
    else:
        argv.append(url)
    try:
        fd, log_path = tempfile.mkstemp(prefix="hexbounty-browser-", suffix=".log")
        with os.fdopen(fd, "wb") as log:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log,
                                    stderr=log, start_new_session=True, close_fds=True)
        try:
            rc = proc.wait(timeout=0.75)
        except subprocess.TimeoutExpired:
            rc = None
        if rc not in (None, 0):
            print(f"Browser: {executable} exited {rc}; error log: {log_path}", file=sys.stderr)
            continue
        print(f"Browser dispatched: {executable} as {os.environ.get('USER', 'desktop user')}")
        print(f"URL: {url}\nBrowser log: {log_path}")
        sys.exit(0)
    except OSError as exc:
        print(f"Browser: {executable}: {exc.strerror}", file=sys.stderr)
print("Browser launch failed. Open " + url + " manually.", file=sys.stderr)
PY
    then
        printf 'Browser launcher failed; services remain running. Open %s manually.\n' "$url" >&2
    fi
}

do_status() {
    require_root_or_docker_access
    require_tools
    configure_urls
    configure_compose_files
    require_files
    validate_compose_scope
    service_status
    if is_ready; then
        printf '[READY] %s\n' "$BASE_URL"
    else
        printf '[NOT READY] %s\n' "$BASE_URL"
        return 1
    fi
}

do_logs() {
    require_root_or_docker_access
    require_tools
    configure_compose_files
    require_files
    if [[ "${1:-}" == "--follow" || "${1:-}" == "-f" ]]; then
        compose logs --tail 200 --follow
    else
        compose logs --tail 200
    fi
}

parse_args() {
    local arg
    while (( $# > 0 )); do
        arg="$1"
        case "$arg" in
            start) COMMAND="start" ;;
            status|stop|restart|logs|open|help) COMMAND="$arg" ;;
            --no-browser) NO_BROWSER=1 ;;
            --browser)
                (( $# >= 2 )) && [[ -n "$2" && "$2" != --* ]] || die "--browser requires a command"
                BROWSER_CHOICE="$2"; BROWSER_PATH=""; shift ;;
            --browser-path)
                (( $# >= 2 )) && [[ "$2" == /* && -f "$2" && -x "$2" ]] || die "--browser-path requires an absolute executable file"
                BROWSER_PATH="$2"; BROWSER_CHOICE=""; shift ;;
            --rebuild) REBUILD=1; COMMAND="start" ;;
            --help|-h) COMMAND="help" ;;
            --follow|-f)
                [[ "$COMMAND" == logs ]] || die "--follow is only valid with logs"
                ;;
            *) die "unknown command or option: $arg (use --help)" ;;
        esac
        shift
    done
}

main() {
    parse_args "$@"
    [[ "$COMMAND" == help ]] && { usage; return 0; }
    resolve_repo_root
    configure_urls
    configure_compose_files
    require_files

    case "$COMMAND" in
        start)
            printf '\n=============================================\n'
            printf '            HEXBOUNTY LAUNCHER\n'
            printf '       AI-Powered Security Operations\n'
            printf '=============================================\n'
            start_stack
            desktop_open "$LOGIN_URL"
            ;;
        status)
            do_status
            ;;
        stop)
            require_root_or_docker_access
            require_tools
            compose stop
            ;;
        restart)
            require_tools
            require_root_or_docker_access
            ensure_docker_daemon
    configure_urls
    configure_compose_files
            require_files
            printf '[RESTART] HexBounty application ....\n'
            compose restart app
            wait_for_ready
            service_status
            ;;
        logs)
            do_logs "${2:-}"
            ;;
        open)
            if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1 || ! is_ready; then
                start_stack
            fi
            desktop_open "$LOGIN_URL"
            ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
