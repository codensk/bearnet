#!/usr/bin/env python3
import argparse
import ssl
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def respond(self, status, body=b"", headers=()):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def chunk(self, body):
        self.wfile.write(b"%X\r\n%s\r\n" % (len(body), body))
        self.wfile.flush()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length:
            self.rfile.read(length)
        self.do_GET()

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/redirect-origin":
            location = f"https://localhost:{self.server.server_port}/origin"
            self.respond(302, headers=(("Location", location),))
            return
        if path == "/redirect-relative":
            self.respond(302, headers=(("Location", "/relative-target"),))
            return
        if path == "/redirect-backslash-network":
            self.respond(302, headers=(("Location", "\\\\evil.example/x"),))
            return
        if path == "/redirect-slash-backslash":
            self.respond(302, headers=(("Location", "/\\evil.example/x"),))
            return
        if path == "/hop":
            self.respond(
                200,
                b"hop-ok",
                (
                    ("Content-Type", "text/plain"),
                    ("Connection", "X-Hop"),
                    ("X-Hop", "remove"),
                    ("Keep-Alive", "timeout=5"),
                ),
            )
            return
        if path == "/large":
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            block = bytes(range(256)) * 256
            for _ in range(64):
                self.chunk(block)
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            return
        if path == "/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.chunk(b"first\n")
            time.sleep(3)
            self.chunk(b"second\n")
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            return
        if path == "/websocket":
            self.send_response(101)
            self.send_header("Connection", "Upgrade")
            self.send_header("Upgrade", "websocket")
            self.end_headers()
            self.close_connection = True
            return
        if path == "/timeout":
            time.sleep(7)
            self.respond(200, b"late")
            return
        if path == "/forbidden":
            self.respond(403, b"forbidden")
            return
        if path == "/not-modified":
            self.respond(304)
            return
        if path == "/missing.png":
            self.respond(404, b"missing")
            return
        if path == "/site":
            self.respond(
                200,
                b'<script src="/assets/app.js"></script>'
                b'<link rel="stylesheet" href="/assets/site.css">'
                b'<img src="/assets/logo.png">',
                (("Content-Type", "text/html; charset=utf-8"),),
            )
            return
        if path == "/broken-resource":
            self.respond(
                200,
                b'<img src="/missing.png">',
                (("Content-Type", "text/html"),),
            )
            return
        if path == "/resource-redirect":
            self.respond(
                200,
                b'<script src="/redirect-relative"></script>',
                (("Content-Type", "text/html"),),
            )
            return
        if path == "/external-resources":
            self.respond(
                200,
                b'<script src="http://127.0.0.1:1/external.js"></script>'
                b'<link rel="stylesheet" href="#styles">'
                b'<link rel="stylesheet" href="mailto:admin@example.invalid">'
                b'<img src="data:image/png;base64,AA==">',
                (("Content-Type", "text/html"),),
            )
            return
        if path == "/capped-resources":
            resources = "".join(
                f'<img src="/assets/{index}.png">' for index in range(10)
            ) + '<img src="/missing.png">'
            self.respond(
                200,
                resources.encode(),
                (("Content-Type", "text/html"),),
            )
            return
        if path == "/request-info":
            authorization = "present" if "Authorization" in self.headers else "absent"
            upgrade = self.headers.get("Upgrade", "absent")
            body = (
                f"host={self.headers.get('Host', 'absent')}\n"
                f"authorization={authorization}\n"
                f"upgrade={upgrade}\n"
            ).encode()
            self.respond(200, body, (("Content-Type", "text/plain"),))
            return

        self.respond(
            200,
            b"decoy-ok",
            (
                ("Content-Type", "text/plain"),
                ("X-Decoy", "present"),
                ("Cache-Control", "public, max-age=60"),
                ("Pragma", "public"),
                ("Expires", "Wed, 01 Jan 2031 00:00:00 GMT"),
            ),
        )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--certificate", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--port-file", required=True)
    parser.add_argument("--plaintext", action="store_true")
    args = parser.parse_args()

    server = Server(("127.0.0.1", 0), Handler)
    if not args.plaintext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(args.certificate, args.key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    Path(args.port_file).write_text(str(server.server_port), encoding="ascii")
    server.serve_forever()


if __name__ == "__main__":
    main()
