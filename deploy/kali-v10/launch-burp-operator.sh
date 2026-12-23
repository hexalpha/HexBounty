#!/bin/sh
set -eu
# Only the distribution-managed Burp JAR; no user launchers or Java agents.
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
config=${HEXB_BURP_BRIDGE_CONFIG:-"$HOME/.local/share/hexbounty/phase100-apps/burp.properties"}
extension=${HEXB_BURP_BRIDGE_JAR:-"$HOME/.local/share/hexbounty/phase100-build/hexbounty-burp-bridge.jar"}
java=/usr/lib/jvm/java-21-openjdk-amd64/bin/java
[ -x "$java" ] || { echo 'Distribution Java 21 runtime is required.' >&2; exit 1; }
[ -r /usr/share/burpsuite/burpsuite.jar ] || { echo 'Distribution Burp installation missing.' >&2; exit 1; }
python3 "$repo/integrations/hexbounty-burp-bridge/preflight.py" "$config" "$extension"
[ "${1:-}" != --check ] || exit 0
export HEXB_BURP_BRIDGE_CONFIG="$config"
exec "$java" -Xmx512m -XX:ActiveProcessorCount=2 -cp "/usr/share/burpsuite/burpsuite.jar:$extension" burp.StartBurp --disable-auto-update --data-dir="$HOME/.local/share/hexbounty/phase100-apps/burp-data" --developer-extension-class-name=HexBountyBridge
