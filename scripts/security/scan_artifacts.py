import argparse
import re
import stat
import tarfile
from pathlib import Path


PUBLIC_METADATA = {
    "README.md", "install.sh", "keys/bearnet-release-public.asc",
    "manifest.json", "manifest.json.asc", "SHA256SUMS", "SHA256SUMS.asc", "RELEASE-NOTES.md",
}
LINUX_PACKAGES = {"bearnet-linux-x86_64.tar.gz", "bearnet-linux-arm64.tar.gz"}
LINUX_MEMBERS = {f"bearnet/bearnet-{name}" for name in ("server", "control", "gateway", "helper")}
MAC_PACKAGE = re.compile(r"BearNet-\d+\.\d+\.\d+-\d+-universal\.dmg")
LIMIT = 128 * 1024 * 1024
SENSITIVE_CONTENT = {
    "profile private key": rb'"identity_private_key"\s*:\s*"(?:[a-fA-F0-9]{64}|BEARNET_TEST_[A-Z_]+)"',
    "private key block": rb"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----\s+[A-Za-z0-9/=+]{16}",
    "bearer credential": rb"(?i)authorization\s*:\s*bearer\s+[A-Za-z0-9_+=/-]{16,}",
    "TOTP seed": rb"(?i)(?:otpauth://[^\s\"]{1,2048}[?&]secret=|totp_secret[\"']?\s*[:=]\s*[\"']?)(?:[A-Z2-7]{16,}|BEARNET_TEST_[A-Z_]+)",
    "GitHub credential": rb"gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{50,}",
}
DIAGNOSTIC_ADDRESS = re.compile(rb"(?im)(?:\bsource[_ ]ip\b|\bpeer[_ ]address\b)\s*[\"']?\s*[:=]")


def scan(stream, diagnostics=False):
    overlap = b""
    total = 0
    while block := stream.read(1024 * 1024):
        total += len(block)
        if total > LIMIT:
            raise ValueError("file exceeds scan size limit")
        data = overlap + block
        for label, pattern in SENSITIVE_CONTENT.items():
            if re.search(pattern, data):
                raise ValueError(label)
        if diagnostics and DIAGNOSTIC_ADDRESS.search(data):
            raise ValueError("address in diagnostics")
        overlap = data[-4096:]


def scan_file(path, diagnostics=False):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("expected a regular file")
    with path.open("rb") as stream:
        scan(stream, diagnostics)


def scan_archive(path):
    with tarfile.open(path, "r|gz") as archive:
        remaining = LINUX_MEMBERS.copy()
        for member in archive:
            if member.name not in remaining or not member.isfile() or not 0 < member.size <= LIMIT:
                raise ValueError("unexpected archive member, type, or size")
            remaining.remove(member.name)
            with archive.extractfile(member) as stream:
                if stream.read(4) != b"\x7fELF":
                    raise ValueError("Linux archive member is not an ELF binary")
                scan(stream)
        if remaining:
            raise ValueError("Linux archive is missing required binaries")


def scan_tree(root, public):
    if root.is_symlink() or not root.is_dir():
        raise ValueError("expected a directory")
    count = 0
    for path in root.rglob("*"):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise ValueError("unexpected symlink")
        if path.is_dir():
            if public and relative != "keys":
                raise ValueError("unexpected directory in public release")
            continue
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError("expected a regular file")
        if public and relative in LINUX_PACKAGES:
            scan_archive(path)
        elif public and MAC_PACKAGE.fullmatch(relative):
            # A separate gate mounts this image and checks its contents and signature.
            scan_file(path)
        elif not public or relative in PUBLIC_METADATA:
            if path.suffix == ".bearnet":
                raise ValueError("profile file in shipped artifact")
            scan_file(path)
        else:
            raise ValueError("unexpected file in public release")
        count += 1
    if not count:
        raise ValueError("empty artifact directory")
    return count


def main():
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group(required=True)
    for mode in ("public", "tree", "diagnostics"):
        modes.add_argument(f"--{mode}", type=Path)
    args = parser.parse_args()
    try:
        if args.diagnostics:
            scan_file(args.diagnostics, diagnostics=True)
            count = 1
        else:
            count = scan_tree(args.public or args.tree, public=bool(args.public))
    except (OSError, tarfile.TarError):
        parser.exit(1, "Artifact scan failed while reading input\n")
    except ValueError as error:
        parser.exit(1, f"Artifact scan failed: {error}\n")
    print(f"Artifact scan passed for {count} files")


if __name__ == "__main__":
    main()
