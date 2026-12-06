#!/usr/bin/env python3
import argparse
import socket
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--family", choices=("ipv4", "ipv6"), required=True)
    parser.add_argument("--protocol", choices=("tcp", "udp"), required=True)
    parser.add_argument("--port-file", required=True)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--reuse-port", action="store_true")
    args = parser.parse_args()
    family = socket.AF_INET if args.family == "ipv4" else socket.AF_INET6
    kind = socket.SOCK_STREAM if args.protocol == "tcp" else socket.SOCK_DGRAM
    address = "127.0.0.1" if args.family == "ipv4" else "::1"
    with socket.socket(family, kind) as holder:
        if args.reuse_port:
            holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        if family == socket.AF_INET6:
            holder.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        holder.bind((address, args.port))
        if kind == socket.SOCK_STREAM:
            holder.listen()
        Path(args.port_file).write_text(str(holder.getsockname()[1]), encoding="ascii")
        while True:
            time.sleep(60)


if __name__ == "__main__":
    main()
