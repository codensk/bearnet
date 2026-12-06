#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
umask 077
snapshot=$(mktemp -d)
trap 'rm -rf -- "$snapshot"' EXIT

# Include the source being prepared for release, including new untracked files.
git ls-files -z --cached --others --exclude-standard -- \
    .github Cargo.toml Cargo.lock rust-toolchain.toml apps crates deploy docs fuzz \
    installer release-public scripts tests web README.md deny.toml sbom |
    python3 -c '
import os, shutil, sys
from pathlib import Path
snapshot = Path(sys.argv[1])
for entry in dict.fromkeys(sys.stdin.buffer.read().split(b"\0")):
    path = Path(os.fsdecode(entry))
    if not entry or not path.exists():
        continue
    if path.is_symlink() or not path.is_file():
        raise SystemExit("Unexpected non-file in source scan")
    destination = snapshot / path
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(path, destination)
' "$snapshot"
report=$(mktemp)
trap 'rm -rf -- "$snapshot"; rm -f -- "$report"' EXIT
if gitleaks dir --redact=100 --no-banner --exit-code 42 --report-format json --report-path "$report" "$snapshot"; then
    exit 0
else
    status=$?
    [[ $status -eq 42 ]] || exit "$status"
fi
python3 - "$snapshot" "$report" <<'PY'
from datetime import date
import hashlib
import json
from pathlib import Path
import sys

snapshot = Path(sys.argv[1])
review = json.loads(Path("tests/security/synthetic-fixtures.json").read_text())
accepted = review["lines"] if date.today() <= date.fromisoformat(review["expires"]) else {}
unexpected = 0
for finding in json.loads(Path(sys.argv[2]).read_text()):
    path = Path(finding["File"]).relative_to(snapshot)
    start, end = finding["StartLine"], finding["EndLine"]
    lines = (snapshot / path).read_bytes().splitlines()[start - 1:end]
    signature = hashlib.sha256(b"\n".join(lines)).hexdigest()
    if (signature in accepted.get(path.as_posix(), []) and
        finding["RuleID"] in {"generic-api-key", "private-key"}):
        continue
    print(f'{path}:{start} ({finding["RuleID"]})', file=sys.stderr)
    unexpected += 1
if unexpected:
    sys.exit(1)
print("Source scan passed with reviewed synthetic test fixtures")
PY
