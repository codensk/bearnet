import argparse
import functools
import http.server
import ssl


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, _format, *_args):
        pass


parser = argparse.ArgumentParser()
parser.add_argument("--directory", required=True)
parser.add_argument("--certificate", required=True)
parser.add_argument("--private-key", required=True)
parser.add_argument("--port", required=True, type=int)
arguments = parser.parse_args()
handler = functools.partial(QuietHandler, directory=arguments.directory)
server = http.server.ThreadingHTTPServer(("0.0.0.0", arguments.port), handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.load_cert_chain(arguments.certificate, arguments.private_key)
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
