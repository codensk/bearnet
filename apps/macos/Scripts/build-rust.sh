#!/usr/bin/env bash
set -euo pipefail

macos_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
root="$(cd "$macos_dir/../.." && pwd)"
artifacts="$macos_dir/Artifacts"
target_dir="$macos_dir/.build/rust-target"
framework="$artifacts/BearNetCore.xcframework"

if ! command -v cargo >/dev/null && [[ -x "$macos_dir/.build/cargo-home/bin/cargo" ]]; then
    export CARGO_HOME="$macos_dir/.build/cargo-home"
    export RUSTUP_HOME="$macos_dir/.build/rustup"
    export PATH="$CARGO_HOME/bin:$PATH"
fi
if ! command -v cargo >/dev/null; then
    printf '%s\n' 'Install Rust with aarch64-apple-darwin and x86_64-apple-darwin targets.' >&2
    exit 1
fi

export MACOSX_DEPLOYMENT_TARGET=14.0
cd "$root"
for target in aarch64-apple-darwin x86_64-apple-darwin; do
    cargo build --locked --release --features ffi -p bearnet-client-core \
        --target "$target" --target-dir "$target_dir"
done

mkdir -p "$artifacts"
stage="$(mktemp -d "$artifacts/.core.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/Headers"
header="$root/crates/client-core/include/bearnet_core.h"
cp "$header" "$stage/Headers/"
cat > "$stage/Headers/module.modulemap" <<'EOF'
module BearNetCore {
    header "bearnet_core.h"
    export *
}
EOF

library=libbearnet_client_core.a
xcrun lipo -create "$target_dir/aarch64-apple-darwin/release/$library" \
    "$target_dir/x86_64-apple-darwin/release/$library" -output "$stage/$library"
slice="$framework/macos-arm64_x86_64"
if [[ -f "$framework/Info.plist" ]] && cmp -s "$stage/$library" "$slice/$library" && \
    cmp -s "$header" "$slice/Headers/bearnet_core.h" && \
    cmp -s "$stage/Headers/module.modulemap" "$slice/Headers/module.modulemap"; then
    exit 0
fi
xcodebuild -create-xcframework -library "$stage/$library" -headers "$stage/Headers" \
    -output "$stage/BearNetCore.xcframework"
if [[ -d "$framework" ]]; then
    mv "$framework" "$stage/previous.xcframework"
fi
if ! mv "$stage/BearNetCore.xcframework" "$framework"; then
    if [[ -d "$stage/previous.xcframework" ]]; then mv "$stage/previous.xcframework" "$framework"; fi
    exit 1
fi
