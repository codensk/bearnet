#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
if [[ $# != 1 || ! -d $1 ]]; then
    echo "Usage: $0 EXISTING_OUTPUT_DIRECTORY" >&2
    exit 2
fi
output=$(cd "$1" && pwd)
umask 077
stage=$(mktemp -d "$output/.sbom.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
cp -R Cargo.toml Cargo.lock rust-toolchain.toml crates "$stage/"
cargo cyclonedx --manifest-path "$stage/Cargo.toml" --format json --spec-version 1.6 \
    --target all --no-build-deps --features bearnet-client-core/ffi
cmp Cargo.lock "$stage/Cargo.lock"
find "$stage/crates" -name '*.cdx.json' -exec mv {} "$stage/" \;
npm --prefix web sbom --sbom-format cyclonedx --package-lock-only --omit=dev >"$stage/bearnet-web.cdx.json"
for report in "$stage"/*.cdx.json; do
    python3 -m json.tool "$report" >/dev/null
done
mv "$stage"/*.cdx.json "$output/"
