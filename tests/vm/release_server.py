import argparse
import functools
import http.server
import ssl
import socket


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, _format, *_args):
        pass


parser = argparse.ArgumentParser()
parser.add_argument("--directory", required=True)
parser.add_argument("--certificate", required=True)
parser.add_argument("--private-key", required=True)
parser.add_argument("--port", required=True, type=int)
parser.add_argument("--ipv6", action="store_true")
arguments = parser.parse_args()
handler = functools.partial(QuietHandler, directory=arguments.directory)
server_type = http.server.ThreadingHTTPServer
if arguments.ipv6:
    class DualStackServer(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6

        def server_bind(self):
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            super().server_bind()

    server_type = DualStackServer
server = server_type(("::" if arguments.ipv6 else "0.0.0.0", arguments.port), handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.load_cert_chain(arguments.certificate, arguments.private_key)
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
