#!/usr/bin/env python3
import sys
from pathlib import Path

EXCLUDED = {
    "connection",
    "date",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


def stable_headers(path, excluded):
    content = Path(path).read_bytes().replace(b"\r\n", b"\n")
    blocks = [block for block in content.split(b"\n\n") if block.startswith(b"HTTP/")]
    if not blocks:
        raise ValueError(f"no HTTP response headers in {path}")
    headers = {}
    for line in blocks[-1].split(b"\n")[1:]:
        if not line:
            continue
        name, separator, value = line.partition(b":")
        if not separator:
            raise ValueError(f"malformed response header in {path}")
        name = name.strip().lower().decode("ascii")
        if name in excluded:
            continue
        headers.setdefault(name, []).append(value.strip().decode("latin1"))
    return dict(sorted(headers.items()))


def main():
    exclude_transport = "--exclude-transport" in sys.argv[1:]
    names = [name for name in sys.argv[1:] if name != "--exclude-transport"]
    if len(names) < 2:
        raise SystemExit(
            "usage: compare_headers.py [--exclude-transport] "
            "<control.headers> <actual.headers> [...]"
        )
    excluded = EXCLUDED | {"alt-svc", "via"} if exclude_transport else EXCLUDED
    controls = [(name, stable_headers(name, excluded)) for name in names]
    expected = controls[0][1]
    failed = False
    for name, actual in controls[1:]:
        if actual != expected:
            differing = sorted(
                key
                for key in expected.keys() | actual.keys()
                if expected.get(key) != actual.get(key)
            )
            print(
                f"stable safe-header mismatch for {name}: {', '.join(differing)}",
                file=sys.stderr,
            )
            failed = True
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
