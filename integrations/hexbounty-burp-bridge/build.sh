#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BURP_API=${BURP_API_JAR:-/usr/share/burpsuite/burpsuite.jar}
OUT=${1:-${HEXB_BURP_BRIDGE_JAR:-$HOME/.local/share/hexbounty/phase100-build/hexbounty-burp-bridge.jar}}
JAVAC=${JAVAC:-javac}
JAR=${JAR:-jar}
JAVA=${JAVA:-/usr/lib/jvm/java-21-openjdk-amd64/bin/java}

[ -r "$BURP_API" ] || { echo "Burp API JAR unavailable: $BURP_API" >&2; exit 1; }
command -v "$JAVAC" >/dev/null 2>&1 || { echo 'javac unavailable' >&2; exit 1; }
command -v "$JAR" >/dev/null 2>&1 || { echo 'jar unavailable' >&2; exit 1; }
mkdir -p "$(dirname -- "$OUT")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM

"$JAVAC" --release 21 -implicit:none -sourcepath "$work/empty-source" -cp "$BURP_API" -d "$work/classes" \
  "$ROOT/src/HexBountyBridge.java" \
  "$ROOT/src/BridgeContractTest.java"

if [ -n "${HEXB_BURP_BRIDGE_CONFIG:-}" ]; then
  HEXB_BURP_BRIDGE_CONFIG="$HEXB_BURP_BRIDGE_CONFIG" "$JAVA" -cp "$BURP_API:$work/classes" BridgeContractTest
fi

set --
for class in "$work"/classes/HexBountyBridge*.class; do
  [ -f "$class" ] || continue
  set -- "$@" "${class##*/}"
done
[ "$#" -gt 0 ] || { echo 'No bridge classes were compiled' >&2; exit 1; }
(cd "$work/classes" && "$JAR" --create --file "$work/bridge.jar" "$@")
unzip -t "$work/bridge.jar" >/dev/null
python3 - "$work/bridge.jar" <<'PYVERIFY'
import sys,zipfile,struct
with zipfile.ZipFile(sys.argv[1]) as jar:
 classes=[(name,struct.unpack('>H',jar.read(name)[6:8])[0]) for name in jar.namelist() if name.endswith('.class')]
 if not classes or any(version>65 or not name.startswith('HexBountyBridge') for name,version in classes):
  raise SystemExit('Unexpected class or bytecode above Java 21')
 print('Verified packaged classes:',classes)
PYVERIFY
mv "$work/bridge.jar" "$OUT"
chmod 0644 "$OUT"

echo "Built Java 21 bridge: $OUT"
