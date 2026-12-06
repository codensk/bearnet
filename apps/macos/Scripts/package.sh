#!/usr/bin/env bash
set -euo pipefail

macos_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $# -ne 1 ]]; then
    printf 'Usage: %s /path/to/signed/BearNet.app\n' "$0" >&2
    exit 2
fi
app="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
"$macos_dir/Scripts/verify-bundle.sh" "$app"
info="$app/Contents/Info.plist"
version="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$info")"
build="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$info")"

mkdir -p "$macos_dir/.build/dist"
output="$macos_dir/.build/dist/BearNet-$version-$build-universal.dmg"
stage="$(mktemp -d "$macos_dir/.build/dist/stage.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/content"
ditto "$app" "$stage/content/BearNet.app"
ln -s /Applications "$stage/content/Applications"
hdiutil create -fs HFS+ -format UDZO -volname BearNet -srcfolder "$stage/content" "$stage/BearNet.dmg"
hdiutil verify "$stage/BearNet.dmg"
mv "$stage/BearNet.dmg" "$output"
printf '%s\n' "$output"
