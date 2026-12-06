#!/usr/bin/env bash
set -euo pipefail
scanner_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
exec python3 "$scanner_dir/scan_artifacts.py" "$@"
