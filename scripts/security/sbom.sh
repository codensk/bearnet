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
npm --prefix web sbom --sbom-format cyclonedx --package-lock-only >"$stage/bearnet-web.cdx.json"
python3 - "$stage" <<'PY'
import json
import sys
from pathlib import Path

stage = Path(sys.argv[1])
reports = sorted(stage.glob("*.cdx.json"))
if len(reports) < 2:
    raise SystemExit("Rust or web SBOM is missing")
for report in reports:
    contents = report.read_text().replace(f"path+{stage.as_uri()}/", "path+bearnet:///")
    report_data = json.loads(contents)
    if report_data["bomFormat"] != "CycloneDX" or not report_data.get("components"):
        raise SystemExit(f"Empty or invalid CycloneDX report: {report.name}")
    if report.name == "bearnet-web.cdx.json":
        package = json.loads(Path("web/package.json").read_text())
        recorded = {component["name"] for component in report_data["components"]}
        if not set(package["dependencies"]).issubset(recorded):
            raise SystemExit("Web SBOM is missing direct dependencies")
    report.write_text(contents)
PY
mv "$stage"/*.cdx.json "$output/"
