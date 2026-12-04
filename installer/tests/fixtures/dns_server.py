#!/usr/bin/env python3
import argparse
import json
import socket
import struct
from collections import defaultdict
from pathlib import Path


def read_name(packet, offset):
    labels = []
    while True:
        length = packet[offset]
        offset += 1
        if length == 0:
            return ".".join(labels).lower(), offset
        if length & 0xC0 or length > 63:
            raise ValueError("unsupported DNS name")
        labels.append(packet[offset:offset + length].decode("ascii"))
        offset += length


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port-file", required=True)
    parser.add_argument("--zone-file", required=True)
    args = parser.parse_args()
    queries = defaultdict(int)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.1", 0))
        Path(args.port_file).write_text(str(server.getsockname()[1]), encoding="ascii")
        while True:
            packet, peer = server.recvfrom(4096)
            try:
                if len(packet) < 17:
                    continue
                identifier, _, questions = struct.unpack("!HHH", packet[:6])
                if questions != 1:
                    continue
                name, offset = read_name(packet, 12)
                query_type, query_class = struct.unpack("!HH", packet[offset:offset + 4])
                offset += 4
                question = packet[12:offset]
                if query_class != 1:
                    continue
                with open(args.zone_file, encoding="utf-8") as zone_stream:
                    zone = json.load(zone_stream)
                record = zone.get(name, {})
                key = {1: "A", 28: "AAAA"}.get(query_type)
                query_number = queries[(name, key)]
                queries[(name, key)] += 1
                sequence = record.get(f"{key}_sequence", []) if key else []
                if sequence:
                    addresses = sequence[min(query_number, len(sequence) - 1)]
                else:
                    addresses = record.get(key, []) if key else []
                answers = bytearray()
                for address in addresses:
                    if key == "A":
                        packed = socket.inet_pton(socket.AF_INET, address)
                    else:
                        packed = socket.inet_pton(socket.AF_INET6, address)
                    answers.extend(struct.pack("!HHHIH", 0xC00C, query_type, 1, 0, len(packed)))
                    answers.extend(packed)
                header = struct.pack("!HHHHHH", identifier, 0x8180, 1, len(addresses), 0, 0)
                server.sendto(header + question + answers, peer)
            except (ValueError, UnicodeError, OSError, KeyError, json.JSONDecodeError):
                continue


if __name__ == "__main__":
    main()
