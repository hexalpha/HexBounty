#!/usr/bin/env bash
set -Eeuo pipefail

readonly SOURCE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/scripts/hexbounty-launcher.sh"
readonly TARGET="/usr/local/bin/HexBounty"
readonly ALIAS="/usr/local/bin/hexbounty"
readonly SUDO_FALLBACK="/usr/bin/HexBounty"

die() { printf 'HexBounty installer: ERROR: %s\n' "$*" >&2; exit 1; }

(( EUID == 0 )) || die "run this installer with sudo: sudo bash deploy/hexbounty/install-launcher.sh"
[[ -f "$SOURCE" && ! -L "$SOURCE" ]] || die "launcher source is missing or symlinked: $SOURCE"
if find "$SOURCE" -perm /022 -print -quit | grep -q .; then
    die "launcher source must not be group- or world-writable"
fi

if [[ -e "$TARGET" || -L "$TARGET" ]]; then
    [[ -f "$TARGET" ]] || die "$TARGET exists but is not a regular managed file"
    grep -q '^# HEXBOUNTY_MANAGED_LAUNCHER$' "$TARGET" || die "refusing to overwrite unrelated $TARGET"
fi

if [[ -e "$ALIAS" || -L "$ALIAS" ]]; then
    if [[ -L "$ALIAS" ]]; then
        [[ "$(readlink -- "$ALIAS")" == "HexBounty" ]] || die "refusing to overwrite unrelated $ALIAS"
    elif ! grep -q '^# HEXBOUNTY_MANAGED_LAUNCHER$' "$ALIAS"; then
        die "refusing to overwrite unrelated $ALIAS"
    fi
fi

if [[ -e "$SUDO_FALLBACK" || -L "$SUDO_FALLBACK" ]]; then
    [[ -L "$SUDO_FALLBACK" ]] || die "refusing to overwrite unrelated $SUDO_FALLBACK"
    [[ "$(readlink -f -- "$SUDO_FALLBACK")" == "$TARGET" ]] || die "refusing to overwrite unrelated $SUDO_FALLBACK"
fi

install -d -o root -g root -m 0755 /usr/local/bin
tmp="$(mktemp /usr/local/bin/.HexBounty.XXXXXX)"
trap 'rm -f -- "$tmp"' EXIT
install -o root -g root -m 0755 "$SOURCE" "$tmp"
mv -f -- "$tmp" "$TARGET"

if [[ ! -e "$ALIAS" ]]; then
    ln -s HexBounty "$ALIAS"
fi
if [[ ! -e "$SUDO_FALLBACK" ]]; then
    # Some Kali sudoers configurations omit /usr/local/bin from secure_path.
    # Keep /usr/local/bin canonical and add only a managed root-owned symlink
    # in the standard sudo command path.
    ln -s "$TARGET" "$SUDO_FALLBACK"
fi

[[ "$(stat -c '%u:%a' "$TARGET")" == "0:755" ]] || die "$TARGET did not install with root ownership and mode 0755"
[[ -x "$TARGET" ]] || die "$TARGET is not executable after installation"
"$TARGET" --help >/dev/null || die "$TARGET --help failed after installation"
[[ "$(readlink -f -- "$SUDO_FALLBACK")" == "$TARGET" ]] || die "$SUDO_FALLBACK does not resolve to the canonical launcher"
printf 'Installed %s (root-owned, mode 0755)\n' "$TARGET"
printf 'Verified by absolute path: %s --help\n' "$TARGET"
printf 'Verified sudo fallback: %s -> %s\n' "$SUDO_FALLBACK" "$TARGET"
