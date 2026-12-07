#!/usr/bin/env bash
set -euo pipefail

ios_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
root="$(cd "$ios_dir/../.." && pwd)"
build_dir="$ios_dir/.build"
artifacts="$ios_dir/Artifacts"
framework="$artifacts/BearNetCore.xcframework"
library=libbearnet_client_core.a
header="$root/crates/client-core/include/bearnet_core.h"

command -v cargo >/dev/null || { echo 'Install Rust and the iOS targets from docs/install/ios.md.' >&2; exit 1; }
xcodegen_bin="${XCODEGEN_BIN:-$(command -v xcodegen || true)}"
if [[ -z "$xcodegen_bin" ]]; then
    xcodegen_bin="$root/apps/macos/.tools/xcodegen/bin/xcodegen"
fi
[[ -x "$xcodegen_bin" ]] || { echo 'Install XcodeGen 2.49.0 or newer or set XCODEGEN_BIN.' >&2; exit 1; }

export IPHONEOS_DEPLOYMENT_TARGET=17.0
cd "$root"
for target in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios; do
    cargo build --locked --release --features ffi -p bearnet-client-core \
        --target "$target" --target-dir "$build_dir/rust-target"
done

mkdir -p "$artifacts"
stage="$(mktemp -d "$artifacts/.core.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/Headers"
cp "$header" "$stage/Headers/"
cat > "$stage/Headers/module.modulemap" <<'MODULE'
module BearNetCore {
    header "bearnet_core.h"
    export *
}
MODULE

xcrun lipo -create "$build_dir/rust-target/aarch64-apple-ios-sim/release/$library" \
    "$build_dir/rust-target/x86_64-apple-ios/release/$library" -output "$stage/$library"
xcodebuild -create-xcframework \
    -library "$build_dir/rust-target/aarch64-apple-ios/release/$library" -headers "$stage/Headers" \
    -library "$stage/$library" -headers "$stage/Headers" \
    -output "$stage/BearNetCore.xcframework"
if [[ -d "$framework" ]]; then mv "$framework" "$stage/previous.xcframework"; fi
if ! mv "$stage/BearNetCore.xcframework" "$framework"; then
    if [[ -d "$stage/previous.xcframework" ]]; then mv "$stage/previous.xcframework" "$framework"; fi
    exit 1
fi

cd "$ios_dir"
"$xcodegen_bin" generate
