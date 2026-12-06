#!/usr/bin/env bash
set -euo pipefail

macos_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
xcodegen_bin="${XCODEGEN_BIN:-$macos_dir/.tools/xcodegen/bin/xcodegen}"
if [[ ! -x "$xcodegen_bin" ]]; then
    xcodegen_bin="$(command -v xcodegen || true)"
fi
if [[ -z "$xcodegen_bin" ]]; then
    printf '%s\n' 'Install XcodeGen 2.49.0 or newer, or set XCODEGEN_BIN.' >&2
    exit 1
fi

cd "$macos_dir"
Scripts/build-rust.sh
export BEARNET_BUNDLE_IDENTIFIER="${BEARNET_BUNDLE_IDENTIFIER:-com.codensk.bearnet}"
exec "$xcodegen_bin" generate
