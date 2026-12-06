#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
python3 - <<'PY'
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

pages = [Path("README.md"), *Path("docs/security").glob("*.md"),
         *Path("docs/install").glob("*.md"), *Path("docs/guide").glob("*.md"),
         Path("docs/operations/troubleshooting.md"), Path("docs/protocol/README.md"), Path("sbom/README.md")]
errors = []
for page in pages:
    text = page.read_text(encoding="utf-8")
    text = re.sub(r"^```.*?^```[^\n]*", "", text, flags=re.M | re.S)
    for link in re.findall(r"(?<!!)\[[^\]\n]+\]\(([^)\n]+)\)", text):
        url = urlsplit(link)
        if url.scheme or url.netloc:
            continue
        destination = page.parent / unquote(url.path) if url.path else page
        if not destination.exists():
            errors.append(f"{page}: missing link target {link}")
if errors:
    raise SystemExit("\n".join(errors))
print(f"Checked local link targets in {len(pages)} documents")
PY
