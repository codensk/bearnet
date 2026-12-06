#!/usr/bin/env bash

dns_validate_domain() {
    local domain=${1-}
    [[ -n $domain && ${#domain} -le 253 ]] || return 1
    [[ $domain != *..* && $domain != .* && $domain != *. ]] || return 1
    local label
    local -a labels
    IFS=. read -r -a labels <<< "$domain"
    for label in "${labels[@]}"; do
        [[ $label =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]] || return 1
    done
}

dns_normalize_ip() {
    local value=${1-}
    local family=${2-}
    python3 - "$value" "$family" <<'PY'
import ipaddress
import sys
try:
    address = ipaddress.ip_address(sys.argv[1])
    if int(sys.argv[2]) != address.version:
        raise ValueError("address family mismatch")
    if not address.is_global or address.is_unspecified or address.is_loopback or address.is_multicast or address.is_link_local:
        raise ValueError("not a public endpoint")
    print(address.compressed)
except ValueError:
    raise SystemExit(1)
PY
}

dns_resolve_records() {
    local domain=${1,,}
    python3 - "$domain" <<'PY'
import ipaddress
import os
import socket
import struct
import sys

name = sys.argv[1].rstrip(".")
server = os.environ.get("BEARNET_DNS_SERVER", "")
if not server:
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as resolver:
            for line in resolver:
                fields = line.split("#", 1)[0].split()
                if len(fields) >= 2 and fields[0] == "nameserver":
                    server = fields[1]
                    break
    except OSError:
        pass
try:
    server_ip = ipaddress.ip_address(server)
    port = int(os.environ.get("BEARNET_DNS_PORT", "53"))
    timeout = float(os.environ.get("BEARNET_DNS_TIMEOUT", "3"))
    if not 1 <= port <= 65535 or not 0.1 <= timeout <= 10:
        raise ValueError("invalid resolver settings")
except ValueError:
    raise SystemExit(1)


def read_name(packet, offset, seen=None):
    if seen is None:
        seen = set()
    labels = []
    next_offset = None
    while True:
        if offset >= len(packet):
            raise ValueError("truncated name")
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("truncated pointer")
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if pointer in seen:
                raise ValueError("pointer loop")
            seen.add(pointer)
            if next_offset is None:
                next_offset = offset + 2
            offset = pointer
            continue
        offset += 1
        if length == 0:
            return ".".join(labels), next_offset or offset
        if length > 63 or offset + length > len(packet):
            raise ValueError("invalid label")
        labels.append(packet[offset:offset + length].decode("ascii").lower())
        offset += length


def query(qtype):
    identifier = struct.unpack("!H", os.urandom(2))[0]
    question_name = b"".join(bytes((len(label),)) + label.encode("ascii") for label in name.split(".")) + b"\0"
    packet = struct.pack("!HHHHHH", identifier, 0x0100, 1, 0, 0, 0)
    packet += question_name + struct.pack("!HH", qtype, 1)
    family = socket.AF_INET if server_ip.version == 4 else socket.AF_INET6
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (str(server_ip), port))
        response, _ = sock.recvfrom(65535)
    if len(response) < 12:
        raise ValueError("short response")
    rid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", response[:12])
    if rid != identifier or not flags & 0x8000 or flags & 0x0200 or qdcount != 1:
        raise ValueError("invalid response")
    rcode = flags & 0xF
    if rcode not in (0, 3):
        raise ValueError("resolver failure")
    offset = 12
    for _ in range(qdcount):
        _, offset = read_name(response, offset)
        offset += 4
    addresses = []
    for _ in range(ancount):
        _, offset = read_name(response, offset)
        if offset + 10 > len(response):
            raise ValueError("short answer")
        rtype, rclass, _, rdlength = struct.unpack("!HHIH", response[offset:offset + 10])
        offset += 10
        if offset + rdlength > len(response):
            raise ValueError("short rdata")
        rdata = response[offset:offset + rdlength]
        offset += rdlength
        if rclass == 1 and rtype == qtype:
            family = socket.AF_INET if qtype == 1 else socket.AF_INET6
            addresses.append(socket.inet_ntop(family, rdata))
    return addresses


try:
    for qtype, label in ((1, "A"), (28, "AAAA")):
        for address in query(qtype):
            parsed = ipaddress.ip_address(address)
            print(label, parsed.compressed)
except (OSError, ValueError, UnicodeError, struct.error):
    raise SystemExit(1)
PY
}

check_domain() {
    if [[ $# -ne 3 ]]; then
        printf 'Ошибка: check_domain требует домен, IPv4 и IPv6.\n' >&2
        return 2
    fi
    local domain=$1
    local ipv4=$2
    local ipv6=$3
    if ! dns_validate_domain "$domain"; then
        printf 'Ошибка: укажите корректное доменное имя без пробелов и посторонних символов.\n' >&2
        return 2
    fi
    if [[ -z $ipv4 && -z $ipv6 ]]; then
        printf 'Ошибка: укажите хотя бы один публичный IP-адрес.\n' >&2
        return 2
    fi
    if [[ -n $ipv4 ]]; then
        if ! ipv4=$(dns_normalize_ip "$ipv4" 4); then
            printf 'Ошибка: некорректный публичный IPv4-адрес.\n' >&2
            return 2
        fi
    fi
    if [[ -n $ipv6 ]]; then
        if ! ipv6=$(dns_normalize_ip "$ipv6" 6); then
            printf 'Ошибка: некорректный публичный IPv6-адрес.\n' >&2
            return 2
        fi
    fi
    local records
    if ! records=$(dns_resolve_records "$domain"); then
        printf 'Ошибка: DNS-запрос не выполнен. Проверьте resolver и доступность DNS; записи не изменялись.\n' >&2
        return 1
    fi
    local family expected found record address
    local mismatch=0
    for family in A AAAA; do
        if [[ $family == A ]]; then
            expected=$ipv4
        else
            expected=$ipv6
        fi
        [[ -n $expected ]] || continue
        found=1
        while read -r record address; do
            if [[ $record == "$family" && $address == "$expected" ]]; then
                found=0
                break
            fi
        done <<< "$records"
        if ((found != 0)); then
            printf 'Ошибка: DNS-запись %s для %s должна указывать на %s. Исправьте запись у DNS-провайдера и повторите проверку; автоматических изменений не выполнено.\n' \
                "$family" "$domain" "$expected" >&2
            mismatch=1
        fi
    done
    if ((mismatch != 0)); then
        return 1
    fi
    return 0
}
