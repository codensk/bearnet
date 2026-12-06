#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
if [[ $# != 1 || $1 != *.dmg ]]; then
    echo "Usage: $0 BearNet.dmg" >&2
    exit 2
fi
image=$1
mountpoint=$(mktemp -d)
attached=false
cleanup() {
    if $attached; then
        hdiutil detach "$mountpoint" >/dev/null || return 1
    fi
    rmdir "$mountpoint"
}
trap cleanup EXIT
hdiutil verify "$image" >/dev/null
hdiutil attach -readonly -nobrowse -mountpoint "$mountpoint" "$image" >/dev/null
attached=true
for item in "$mountpoint"/* "$mountpoint"/.[!.]* "$mountpoint"/..?*; do
    [[ -e $item || -L $item ]] || continue
    case "${item##*/}" in
        BearNet.app) [[ -d $item && ! -L $item ]] ;;
        Applications) [[ -L $item && $(readlink "$item") == /Applications ]] ;;
        *) echo "Unexpected disk image contents" >&2; exit 1 ;;
    esac
done
"$root/scripts/security/artifact-scan.sh" --tree "$mountpoint/BearNet.app"
"$root/apps/macos/Scripts/verify-bundle.sh" --distribution "$mountpoint/BearNet.app"
xcrun stapler validate "$image"
