#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

test -x scripts/test-fuzz.sh
test -x scripts/security/sbom.sh
test -x scripts/security/macos-entitlements.sh
test -x tests/load/run-reference.sh
python3 tests/soak/check-invariants.py --self-test
python3 - <<'PY'
from pathlib import Path

contracts = {
    "README.md": ["без независимого аудита", "публичный IPv4", "Intel"],
    "docs/security/limitations.md": ["Developer ID Application", "Apple Silicon", "Intel", "2,5 Гбит/с"],
    "docs/install/macos.md": ["Импортировать", "Диагностику", "Developer ID Application"],
}
for filename, expected in contracts.items():
    text = Path(filename).read_text(encoding="utf-8")
    for phrase in expected:
        if phrase not in text:
            raise SystemExit(f"{filename}: required text is missing ({phrase})")
print("Verified documented local entry points and release status")
PY
