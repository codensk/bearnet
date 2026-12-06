"""Create signed-manifest payloads for the disposable VM release server."""
import hashlib
import io
import json
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path

MIGRATION_FAILURE = b"""#!/bin/sh
[ "$1" = --maintenance-migrate ] || exit 81
python3 - <<'PY'
import sqlite3
with sqlite3.connect("/var/lib/bearnet/control/control.db") as connection:
    connection.execute("PRAGMA user_version = 999")
PY
exit 82
"""


def write_variant(baseline, destination, version):
    with tarfile.open(baseline, "r:gz") as original, tarfile.open(destination, "w:gz") as candidate:
        for member in original.getmembers():
            with original.extractfile(member) as stream:
                data = stream.read()
            if version == "0.1.1" and member.name == "bearnet/bearnet-helper":
                # The ELF loader ignores the trailer. A distinct digest proves activation.
                data += b"bearnet-disposable-release-0.1.1\n"
            elif version == "0.1.2" and member.name == "bearnet/bearnet-control":
                data = MIGRATION_FAILURE
            elif version == "0.1.3" and member.name == "bearnet/bearnet-gateway":
                data = b"#!/bin/sh\nexec sleep 300\n"
            member.size = len(data)
            candidate.addfile(member, io.BytesIO(data))


def write_manifest(directory, archive, architecture):
    path = directory / archive
    with path.open("rb") as artifact:
        digest = hashlib.file_digest(artifact, "sha256").hexdigest()
    manifest = {
        "version": directory.name,
        "channel": "beta",
        "released_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "artifacts": [{
            "name": archive,
            "os": "linux",
            "arch": architecture,
            "sha256": digest,
            "size": path.stat().st_size,
        }],
    }
    (directory / "manifest.json").write_text(json.dumps(manifest, separators=(",", ":")), encoding="utf-8")


def main(root, scenario, architecture):
    if architecture not in ("x86_64", "arm64"):
        raise SystemExit("unknown architecture")
    archive = f"bearnet-linux-{architecture}.tar.gz"
    baseline = root / "0.1.0" / archive
    write_manifest(baseline.parent, archive, architecture)
    if scenario in ("update-rollback", "restore"):
        for version in ("0.1.1", "0.1.2", "0.1.3"):
            directory = root / version
            directory.mkdir()
            write_variant(baseline, directory / archive, version)
            write_manifest(directory, archive, architecture)


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
