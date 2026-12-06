import json
from pathlib import Path


def write_seed(target, name, data):
    directory = FUZZ / "corpus" / target
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_bytes(data)


FUZZ = Path(__file__).resolve().parents[1]
vectors = FUZZ.parent / "crates/protocol/tests/vectors"
for target in ("client_hello", "server_hello"):
    vector = json.loads((vectors / f"{target.replace('_', '-')}.json").read_text())
    packet = bytes.fromhex(vector["wire"])
    write_seed(target, "vector", packet)
    write_seed(target, "truncated", packet[:-1])

write_seed("noise_handshake", "encoded-hello", b"\x01\x01\x01" + bytes(42) + b"\x60" + bytes(96))
write_seed("data_frame", "empty-ciphertext", bytes(16))
write_seed("data_frame", "truncated-header", bytes(15))

# A small legal binary message and input at the gateway's configured boundary.
mask = b"\x01\x02\x03\x04"
write_seed("websocket_message", "masked-binary", b"\x82\x81" + mask + b"\x40")
write_seed("websocket_message", "truncated-message", b"\x82\x81" + mask)
length = 65552
write_seed("websocket_message", "over-message-limit", b"\x82\xff" + length.to_bytes(8, "big") + mask + bytes(length))

write_seed("profile_file", "over-byte-limit", b"\x00{}")
write_seed("profile_file", "nested-json", b'{"tunnel_ips":' + b"[" * 256 + b"0" + b"]" * 256 + b"}")
write_seed("profile_file", "truncated-json", b'{"format_version":1,')
write_seed("profile_file", "synthetic-profile", json.dumps({
    "format_version": 1,
    "profile_id": "00000000-0000-0000-0000-000000000001",
    "identity_private_key": "00" * 32,
    "server_public_key": "00" * 32,
    "udp_endpoint": "127.0.0.1:1",
    "tunnel_ips": ["192.0.2.1"],
    "mtu": 1280,
}).encode())
write_seed("session_state", "counter-sequence", bytes.fromhex("3f01800100000002800200"))
