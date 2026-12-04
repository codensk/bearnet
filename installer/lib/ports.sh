#!/usr/bin/env bash

ports_valid_number() {
    local value=${1-}
    [[ $value =~ ^[0-9]+$ && ${#value} -le 5 ]] || return 1
    ((10#$value >= 1 && 10#$value <= 65535))
}

check_ports() {
    if [[ $# -ne 5 ]]; then
        printf 'Ошибка: check_ports требует UDP, HTTPS, порт панели, IPv4 и IPv6.\n' >&2
        return 2
    fi
    local udp=$1
    local https=$2
    local admin=$3
    local ipv4=$4
    local ipv6=$5
    local value
    for value in "$udp" "$https" "$admin"; do
        if ! ports_valid_number "$value"; then
            printf 'Ошибка: каждый порт должен быть целым числом от 1 до 65535.\n' >&2
            return 2
        fi
    done
    if ((10#$https == 10#$admin)); then
        printf 'Ошибка: HTTPS-порт и порт панели должны различаться.\n' >&2
        return 2
    fi
    if [[ -z $ipv4 && -z $ipv6 ]]; then
        printf 'Ошибка: выберите хотя бы одно семейство адресов IPv4 или IPv6.\n' >&2
        return 2
    fi
    local conflict
    if conflict=$(python3 - "$udp" "$https" "$admin" "$ipv4" "$ipv6" <<'PY'
import ipaddress
import socket
import sys

udp, https, admin = (int(value) for value in sys.argv[1:4])
selected = []
for value, version in ((sys.argv[4], 4), (sys.argv[5], 6)):
    if not value:
        continue
    try:
        address = ipaddress.ip_address(value)
        if address.version != version:
            raise ValueError("family mismatch")
    except ValueError:
        print("ADDRESS", file=sys.stdout)
        raise SystemExit(2)
    selected.append(version)
if not selected:
    print("ADDRESS", file=sys.stdout)
    raise SystemExit(2)

def active_tcp_listener(port, version):
    paths = ["/proc/net/tcp6"] if version == 6 else ["/proc/net/tcp", "/proc/net/tcp6"]
    readable = False
    for path in paths:
        try:
            with open(path, encoding="ascii") as table:
                lines = table.readlines()[1:]
        except FileNotFoundError:
            continue
        except OSError:
            return True
        readable = True
        for line in lines:
            fields = line.split()
            if len(fields) >= 4 and fields[3] == "0A":
                if int(fields[1].rsplit(":", 1)[1], 16) == port:
                    return True
    return not readable


def new_socket(family, kind, reusable=False):
    sock = socket.socket(family, kind)
    sockets.append(sock)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    if reusable:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    return sock


def bind_listener(sock, address, port, kind):
    sock.bind((address, port))
    if kind == socket.SOCK_STREAM:
        sock.listen(1)


sockets = []
try:
    for version in selected:
        family = socket.AF_INET if version == 4 else socket.AF_INET6
        address = "0.0.0.0" if version == 4 else "::"
        for label, port, kind in (("UDP", udp, socket.SOCK_DGRAM), ("HTTPS", https, socket.SOCK_STREAM), ("ADMIN", admin, socket.SOCK_STREAM)):
            sock = new_socket(family, kind)
            try:
                bind_listener(sock, address, port, kind)
            except OSError:
                sock.close()
                if kind != socket.SOCK_STREAM or active_tcp_listener(port, version):
                    print(label, port, f"IPv{version}")
                    raise SystemExit(1)
                sock = new_socket(family, kind, reusable=True)
                try:
                    bind_listener(sock, address, port, kind)
                except OSError:
                    print(label, port, f"IPv{version}")
                    raise SystemExit(1)
finally:
    for sock in sockets:
        sock.close()
PY
    ); then
        return 0
    else
        local probe_status=$?
        if [[ $conflict == ADDRESS ]]; then
            printf 'Ошибка: публичный IP-адрес не соответствует выбранному семейству.\n' >&2
            return 2
        fi
        if [[ $conflict =~ ^(UDP|HTTPS|ADMIN)\ ([0-9]+)\ (IPv4|IPv6)$ ]]; then
            local label=${BASH_REMATCH[1]}
            local port=${BASH_REMATCH[2]}
            local family=${BASH_REMATCH[3]}
            if [[ $label == ADMIN ]]; then
                printf 'Ошибка: TCP-порт панели %s занят для %s. Освободите порт или выберите другой.\n' "$port" "$family" >&2
                return 12
            elif [[ $label == HTTPS ]]; then
                printf 'Ошибка: HTTPS TCP-порт %s занят для %s. Освободите порт или выберите другой.\n' "$port" "$family" >&2
                return 11
            else
                printf 'Ошибка: UDP-порт %s занят для %s. Освободите порт или выберите другой.\n' "$port" "$family" >&2
                return 10
            fi
        else
            printf 'Ошибка: не удалось проверить доступность портов.\n' >&2
        fi
        return "$probe_status"
    fi
}
