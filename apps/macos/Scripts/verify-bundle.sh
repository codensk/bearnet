#!/usr/bin/env bash
set -euo pipefail

distribution=false
if [[ ${1:-} == --distribution ]]; then
    distribution=true
    shift
fi
if [[ $# -ne 1 ]]; then
    printf 'Usage: %s [--distribution] /path/to/signed/BearNet.app\n' "$0" >&2
    exit 2
fi
app="$1"
if [[ -n $(find "$app" -name '*.xctest' -print -quit) ]]; then
    echo 'Test bundles must be removed by building a standalone app before packaging.' >&2
    exit 1
fi
codesign --verify --deep --strict "$app"

info="$app/Contents/Info.plist"
read_plist() { /usr/libexec/PlistBuddy -c "Print :$2" "$1"; }
team_of() { codesign -dv "$1" 2>&1 | sed -n 's/^TeamIdentifier=//p'; }
identifier="$(read_plist "$info" CFBundleIdentifier)"
version="$(read_plist "$info" CFBundleShortVersionString)"
build="$(read_plist "$info" CFBundleVersion)"
team="$(team_of "$app")"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$build" =~ ^[0-9]+$ && "$team" =~ ^[A-Z0-9]{10}$ ]]
[[ "$(read_plist "$info" BearNetActivationEnabled)" == YES ]]
[[ "$(read_plist "$info" LSMinimumSystemVersion)" == 14.0 ]]
if icon="$(read_plist "$info" CFBundleIconFile 2>/dev/null)"; then
    [[ -s "$app/Contents/Resources/$icon.icns" ]]
fi

for bundle in "$app" "$app"/Contents/Library/SystemExtensions/"$identifier".{tunnel,guard}.systemextension; do
    plist="$bundle/Contents/Info.plist"
    executable="$(read_plist "$plist" CFBundleExecutable)"
    [[ "$(team_of "$bundle")" == "$team" ]]
    [[ "$(read_plist "$plist" CFBundleVersion)" == "$build" ]]
    [[ "$(read_plist "$plist" CFBundleShortVersionString)" == "$version" ]]
    architectures="$(/usr/bin/lipo -archs "$bundle/Contents/MacOS/$executable")"
    [[ " $architectures " == *" arm64 "* && " $architectures " == *" x86_64 "* ]]
    if $distribution; then
        signature="$(codesign -dv --verbose=4 "$bundle" 2>&1)"
        if [[ "$signature" != *'Authority=Developer ID Application:'* ||
              "$signature" != *'(runtime)'* || ! -s "$bundle/Contents/embedded.provisionprofile" ]]; then
            printf 'Missing Developer ID, hardened runtime, or provisioning profile in %s\n' "${bundle##*/}" >&2
            exit 1
        fi
    fi
done

guard_info="$app/Contents/Library/SystemExtensions/$identifier.guard.systemextension/Contents/Info.plist"
tunnel_info="$app/Contents/Library/SystemExtensions/$identifier.tunnel.systemextension/Contents/Info.plist"
[[ "$(read_plist "$guard_info" 'NetworkExtension:NEProviderClasses:com.apple.networkextension.filter-packet')" == *.GuardProvider ]]
[[ "$(read_plist "$tunnel_info" 'NetworkExtension:NEProviderClasses:com.apple.networkextension.packet-tunnel')" == *.TunnelProvider ]]
[[ "$(read_plist "$guard_info" 'NetworkExtension:NEMachServiceName')" == "$team.$identifier.guard" ]]
[[ "$(read_plist "$tunnel_info" 'NetworkExtension:NEMachServiceName')" == "$team.$identifier.tunnel" ]]

signing_info="$(codesign -dv "$app" 2>&1)"
entitlement_suffix=''
if [[ "$signing_info" == *'Authority=Developer ID Application:'* ]]; then
    entitlement_suffix='-systemextension'
fi

# Read the signed entitlements through Security.framework. codesign's display
# format varies with the macOS version and the signature's DER encoding.
swift - "$app" "$identifier" "$team" "$entitlement_suffix" "$distribution" <<'SWIFT'
import Foundation
import Security

let app = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
let identifier = CommandLine.arguments[2]
let group = "\(CommandLine.arguments[3]).\(identifier)"
let suffix = CommandLine.arguments[4]
let distribution = CommandLine.arguments[5] == "true"
let tunnel = "packet-tunnel-provider" + suffix
let filter = "content-filter-provider" + suffix

func verify(_ bundle: URL, providers: Set<String>, isHost: Bool) {
    var code: SecStaticCode?
    var information: CFDictionary?
    guard SecStaticCodeCreateWithPath(bundle as CFURL, [], &code) == errSecSuccess,
          let code,
          SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess,
          let information = information as? [String: Any],
          let entitlements = information[kSecCodeInfoEntitlementsDict as String] as? [String: Any],
          let actual = entitlements["com.apple.developer.networking.networkextension"] as? [String],
          Set(actual) == providers,
          isHost ? entitlements["com.apple.developer.system-extension.install"] as? Bool == true
                 : (entitlements["com.apple.security.application-groups"] as? [String])?.contains(group) == true else {
        FileHandle.standardError.write(Data("Invalid network extension entitlements in \(bundle.lastPathComponent)\n".utf8))
        exit(1)
    }
    if distribution {
        let network = "com.apple.developer.networking.networkextension"
        let install = "com.apple.developer.system-extension.install"
        let groups = "com.apple.security.application-groups"
        let expected: Set<String> = isHost ? [network, install] : [network, groups]
        let applicationID = "com.apple.application-identifier"
        let teamID = "com.apple.developer.team-identifier"
        let bundleID = Bundle(url: bundle)?.bundleIdentifier
        let expectedApplicationID = bundleID.map { "\(CommandLine.arguments[3]).\($0)" }
        guard Set(entitlements.keys).subtracting([applicationID, teamID]) == expected,
              entitlements[applicationID] == nil || entitlements[applicationID] as? String == expectedApplicationID,
              entitlements[teamID] == nil || entitlements[teamID] as? String == CommandLine.arguments[3],
              isHost || entitlements[groups] as? [String] == [group] else {
            FileHandle.standardError.write(Data("Unexpected distribution entitlements in \(bundle.lastPathComponent)\n".utf8))
            exit(1)
        }
    }
}

verify(app, providers: [tunnel, filter], isHost: true)
let extensions = app.appendingPathComponent("Contents/Library/SystemExtensions", isDirectory: true)
verify(extensions.appendingPathComponent("\(identifier).tunnel.systemextension"), providers: [tunnel], isHost: false)
verify(extensions.appendingPathComponent("\(identifier).guard.systemextension"), providers: [filter], isHost: false)
SWIFT

printf 'BearNet %s (%s), team %s, arm64 and x86_64, both providers verified.\n' "$version" "$build" "$team"
