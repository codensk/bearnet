#!/usr/bin/env bash
set -euo pipefail

macos_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$macos_dir"

check_entitlements() {
    python3 - <<'PY'
from pathlib import Path
from plistlib import loads

network_extension = 'com.apple.developer.networking.networkextension'
application_groups = {'com.apple.security.application-groups': ['$(BEARNET_PROVIDER_GROUP)']}
allowed = {
    'Sources/App/BearNet.entitlements': {'com.apple.developer.system-extension.install': True, network_extension: ['packet-tunnel-provider', 'content-filter-provider']},
    'Sources/App/BearNet.DeveloperID.entitlements': {'com.apple.developer.system-extension.install': True, network_extension: ['packet-tunnel-provider-systemextension', 'content-filter-provider-systemextension']},
    'Sources/Tunnel/Tunnel.entitlements': {network_extension: ['packet-tunnel-provider'], **application_groups},
    'Sources/Guard/Guard.entitlements': {network_extension: ['content-filter-provider'], **application_groups},
    'Sources/Tunnel/Tunnel.DeveloperID.entitlements': {network_extension: ['packet-tunnel-provider-systemextension'], **application_groups},
    'Sources/Guard/Guard.DeveloperID.entitlements': {network_extension: ['content-filter-provider-systemextension'], **application_groups},
}
for path, entitlements in allowed.items():
    if loads(Path(path).read_bytes()) != entitlements:
        raise SystemExit(f'Unexpected entitlements in {path}')
for provider, suffix in [('Tunnel', 'tunnel'), ('Guard', 'guard')]:
    info = loads(Path(f'Sources/{provider}/Info.plist').read_bytes())
    if info['NetworkExtension']['NEMachServiceName'] != f'$(BEARNET_PROVIDER_GROUP).{suffix}':
        raise SystemExit(f'Unexpected Mach service name for {provider}')
print('Host and provider source entitlements passed.')
PY
}

case "${1:-build}" in
    --lint)
        check_entitlements
        exit 0
        ;;
    --verify-installed)
        app=/Applications/BearNet.app
        codesign --verify --strict --deep "$app"
        team="$(codesign -d --verbose=4 "$app" 2>&1 | sed -n 's/^TeamIdentifier=//p')"
        if [[ ! "$team" =~ ^[A-Z0-9]{10}$ ]]; then
            printf '%s\n' 'BearNet.app has no valid signing Team ID.' >&2
            exit 1
        fi
        app_id="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$app/Contents/Info.plist")"
        registered="$(systemextensionsctl list)"
        for extension in "$app_id".{tunnel,guard}; do
            plist="$app/Contents/Library/SystemExtensions/$extension.systemextension/Contents/Info.plist"
            version="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$plist")"
            if ! awk -v id="$extension" -v team="$team" -v version="$version" \
                '$1 == "*" && $2 == "*" && $3 == team && $4 == id && $5 ~ ("/" version "[)]$") && /\[activated enabled\]/ { found = 1 } END { exit !found }' \
                <<< "$registered"; then
                printf '%s is not activated and enabled for team %s.\n' "$extension" "$team" >&2
                exit 1
            fi
        done
        printf '%s\n' 'Both signed BearNet system extensions are activated and enabled.'
        exit 0
        ;;
    build) ;;
    *) printf 'Usage: %s [--lint|--verify-installed]\n' "$0" >&2; exit 2 ;;
esac

check_entitlements
if [[ ! "${BEARNET_DEVELOPMENT_TEAM:-}" =~ ^[A-Z0-9]{10}$ ]]; then
    printf '%s\n' 'Set BEARNET_DEVELOPMENT_TEAM to the 10-character Apple Development Team ID.' >&2
    exit 1
fi
for setting in BEARNET_APP_PROFILE BEARNET_TUNNEL_PROFILE BEARNET_GUARD_PROFILE; do
    if [[ -z "${!setting:-}" ]]; then
        printf 'Set %s to the name or UUID of an installed macOS development profile.\n' "$setting" >&2
        exit 1
    fi
done

app_id="${BEARNET_BUNDLE_IDENTIFIER:-com.codensk.bearnet}"
BEARNET_BUNDLE_IDENTIFIER="$app_id" Scripts/generate-project.sh
xcodebuild -project BearNet.xcodeproj -scheme BearNet -configuration Debug \
    -destination 'generic/platform=macOS' -derivedDataPath .build/DerivedData \
    "DEVELOPMENT_TEAM=$BEARNET_DEVELOPMENT_TEAM" \
    "BEARNET_APP_PROFILE=$BEARNET_APP_PROFILE" \
    "BEARNET_TUNNEL_PROFILE=$BEARNET_TUNNEL_PROFILE" \
    "BEARNET_GUARD_PROFILE=$BEARNET_GUARD_PROFILE" build

app="$macos_dir/.build/DerivedData/Build/Products/Debug/BearNet.app"
codesign --verify --strict --deep "$app"
for bundle in "$app" "$app"/Contents/Library/SystemExtensions/"$app_id".{tunnel,guard}.systemextension; do
    team="$(codesign -d --verbose=4 "$bundle" 2>&1 | sed -n 's/^TeamIdentifier=//p')"
    [[ "$team" == "$BEARNET_DEVELOPMENT_TEAM" ]] || { printf 'Wrong signing team for %s\n' "$bundle" >&2; exit 1; }
    executable="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$bundle/Contents/Info.plist")"
    architectures="$(/usr/bin/lipo -archs "$bundle/Contents/MacOS/$executable")"
    if [[ " $architectures " != *" arm64 "* || " $architectures " != *" x86_64 "* ]]; then
        printf 'Missing universal architecture in %s (%s).\n' "$bundle" "$architectures" >&2
        exit 1
    fi
done
printf 'Signed development bundle: %s\n' "$app"
