#!/usr/bin/env python3
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

MAX_HTML_BYTES = 2 * 1024 * 1024
MAX_RESOURCES = 10


class ResourceParser(HTMLParser):
    def __init__(self, root_url):
        super().__init__(convert_charrefs=True)
        self.root = urlsplit(root_url)
        self.resources = []
        self.seen = set()
        self.invalid = False

    def handle_starttag(self, tag, attrs):
        if len(self.resources) >= MAX_RESOURCES:
            return
        attributes = dict(attrs)
        if tag == "script":
            reference = attributes.get("src")
        elif tag in ("img", "link"):
            reference = attributes.get("src" if tag == "img" else "href")
        else:
            return
        if not reference or reference.startswith("#"):
            return
        try:
            target = urlsplit(urljoin(self.root.geturl(), reference))
            if target.scheme in ("data", "mailto") or target.scheme != self.root.scheme:
                return
            if target.username is not None or target.password is not None:
                return
            target_port = target.port if target.port is not None else 443
            root_port = self.root.port if self.root.port is not None else 443
            if target.hostname != self.root.hostname or target_port != root_port:
                return
            target = target._replace(fragment="")
            normalized = target.geturl()
        except ValueError:
            self.invalid = True
            return
        if normalized not in self.seen:
            self.seen.add(normalized)
            self.resources.append(normalized)


def usable_response(url):
    try:
        result = subprocess.run(
            [
                "curl",
                "-q",
                "--noproxy",
                "*",
                "--silent",
                "--output",
                "/dev/null",
                "--connect-timeout",
                "3",
                "--max-time",
                "5",
                "--proto",
                "=https",
                "--request",
                "GET",
                "--write-out",
                "%{http_code}",
                "--url",
                url,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=7,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if result.returncode != 0 or not result.stdout.isdigit():
        return False
    return 200 <= int(result.stdout) < 300


def main():
    if len(sys.argv) != 3:
        return 1
    try:
        with Path(sys.argv[2]).open("rb") as body_file:
            body = body_file.read(MAX_HTML_BYTES)
        text = body.decode("utf-8", errors="replace")
        parser = ResourceParser(sys.argv[1])
        parser.feed(text)
        parser.close()
    except (OSError, ValueError):
        return 1
    if parser.invalid:
        return 1
    return 0 if all(usable_response(url) for url in parser.resources) else 1


if __name__ == "__main__":
    raise SystemExit(main())
