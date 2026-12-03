#!/usr/bin/env python3
import argparse
import hashlib
import json
from pathlib import Path

FILENAMES = {
    "installer_logs": {"installer.log"},
    "terminal_outputs": {"terminal-output"},
    "pty_outputs": {"pty-output"},
    "redact_stream_outputs": {"redacted"},
}


def positive_integer(value):
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("value must be positive")
    return parsed


def sha256(value):
    return hashlib.sha256(value).hexdigest()


def matches_artifact(category, name):
    if category == "terminal_outputs":
        return name == "prompt" or name == "terminal-output" or name.startswith("terminal-output.")
    return name in FILENAMES[category]


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--canaries", type=Path, required=True)
    parser.add_argument("--expected-logs", type=positive_integer, required=True)
    parser.add_argument("--expected-canaries", type=positive_integer, required=True)
    return parser.parse_args()


def main():
    args = parse_args()
    root = args.root.resolve()
    if not root.is_dir():
        raise SystemExit(f"scan root is not a directory: {root}")

    canaries = args.canaries.read_bytes().splitlines()
    errors = []
    if any(not canary for canary in canaries):
        errors.append({"code": "EMPTY_CANARY"})
        canaries = [canary for canary in canaries if canary]
    if len(set(canaries)) != len(canaries):
        errors.append({"code": "DUPLICATE_CANARY"})

    counts = {"canaries": len(canaries)}
    if len(canaries) != args.expected_canaries:
        errors.append({
            "code": "CANARY_COUNT_MISMATCH",
            "expected": args.expected_canaries,
            "actual": len(canaries),
        })

    files = {}
    raw_artifacts = {}
    for category in FILENAMES:
        paths = sorted(
            (
                path for path in root.rglob("*")
                if matches_artifact(category, path.name) and path.is_file() and not path.is_symlink()
            ),
            key=lambda path: path.relative_to(root).as_posix(),
        )
        files[category] = []
        raw_artifacts[category] = []
        for path in paths:
            relative = path.relative_to(root).as_posix()
            content = path.read_bytes()
            files[category].append({
                "path": relative,
                "bytes": len(content),
                "sha256": sha256(content),
            })
            raw_artifacts[category].append((relative, content))
        counts[category] = len(paths)
        if not paths:
            errors.append({"code": "ARTIFACT_SET_EMPTY", "category": category})

    if counts["installer_logs"] != args.expected_logs:
        errors.append({
            "code": "LOG_COUNT_MISMATCH",
            "expected": args.expected_logs,
            "actual": counts["installer_logs"],
        })

    leaks = []
    for category, artifacts in raw_artifacts.items():
        for relative, content in artifacts:
            for index, canary in enumerate(canaries):
                if canary in content:
                    leaks.append({
                        "category": category,
                        "path": relative,
                        "canary_index": index,
                        "canary_sha256": sha256(canary),
                    })

    report = {
        "root": str(root),
        "expected": {
            "installer_logs": args.expected_logs,
            "canaries": args.expected_canaries,
        },
        "counts": counts,
        "files": files,
        "canaries": [
            {"index": index, "bytes": len(canary), "sha256": sha256(canary)}
            for index, canary in enumerate(canaries)
        ],
        "leaks": leaks,
        "errors": errors,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 1 if errors or leaks else 0


if __name__ == "__main__":
    raise SystemExit(main())
