#!/usr/bin/env python3
"""Build the public entry point from the Linux deployment files only."""

import base64
import gzip
import hashlib
import io
import re
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / "release-public/install.sh"
DEPLOY_DIRS = ("caddy", "maintenance", "systemd", "sysctl.d", "logrotate.d")


def build(version: str, signer: str) -> str:
    template = TEMPLATE.read_text(encoding="utf-8")
    trust = ROOT / "installer/lib/verify.sh"
    pin = re.search(
        r'^  local production_fingerprint="([A-F0-9]{40})"$',
        trust.read_text(encoding="utf-8"), re.MULTILINE,
    )
    channel = re.search(
        r"^readonly RELEASE_BASE_URL='(https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._-]+)*)'$",
        template, re.MULTILINE,
    )
    if pin is None or channel is None:
        return template
    if pin[1] != signer:
        raise ValueError("Release signing key does not match the pinned production fingerprint")
    key = ROOT / "installer/keys/bearnet-release-public.asc"
    if not key.is_file() or key.is_symlink():
        raise ValueError("Pinned production public key is missing")
    if not re.fullmatch(r"[0-9A-Za-z.+-]{1,64}", version):
        raise ValueError("Invalid release version")

    files = [
        "installer/install.sh", "installer/bearnetctl.sh",
        "installer/manifest.schema.json", key.relative_to(ROOT).as_posix(),
        "scripts/check-decoy.sh", "scripts/check_decoy_resources.py",
        "scripts/render-caddyfile.sh",
        "deploy/Caddyfile.template",
    ]
    files += [p.relative_to(ROOT).as_posix() for p in (ROOT / "installer/lib").glob("*.sh")]
    for folder in DEPLOY_DIRS:
        files += [p.relative_to(ROOT).as_posix() for p in (ROOT / "deploy" / folder).iterdir()]

    archive = io.BytesIO()
    with gzip.GzipFile(fileobj=archive, mode="wb", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as tar:
            for name in sorted(files):
                source = ROOT / name
                if not source.is_file() or source.is_symlink():
                    raise ValueError(f"Invalid deployment file: {name}")
                content = source.read_bytes()
                entry = tarfile.TarInfo(name)
                entry.size = len(content)
                entry.mode = 0o755 if source.stat().st_mode & 0o111 else 0o644
                tar.addfile(entry, io.BytesIO(content))
    content = archive.getvalue()
    payload = base64.encodebytes(content).decode("ascii")
    fields = {
        "RELEASE_VERSION": version,
        "INSTALLER_SHA256": hashlib.sha256(content).hexdigest(),
    }
    for name, value in fields.items():
        template = template.replace(f"readonly {name}=''", f"readonly {name}='{value}'", 1)
    return template.replace("BEARNET_INSTALLER_PAYLOAD'\n", "BEARNET_INSTALLER_PAYLOAD'\n" + payload, 1)


if __name__ == "__main__":
    version, signer, destination = sys.argv[1:]
    Path(destination).write_text(build(version, signer), encoding="utf-8")
