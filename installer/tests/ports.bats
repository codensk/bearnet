#!/usr/bin/env bats

load task4_helper

check_ports_fixture() {
    make_task4_script <<'SCRIPT'
check_ports "$CHECK_UDP" "$CHECK_HTTPS" "$CHECK_ADMIN" "$CHECK_IPV4" "$CHECK_IPV6"
SCRIPT
    run env CHECK_UDP="$1" CHECK_HTTPS="$2" CHECK_ADMIN="$3" \
        CHECK_IPV4="$4" CHECK_IPV6="$5" bash "$TEST_SCRIPT"
}

@test "free UDP HTTPS and admin ports pass on the selected IPv4 family" {
    check_ports_fixture 51820 18443 19443 1.1.1.10 ''
    [ "$status" -eq 0 ]
}

@test "invalid zero 65536 malformed and identical HTTPS/admin ports are rejected" {
    local udp https admin
    for ports in '0 18443 19443' '51820 65536 19443' '51820 18443 18443' 'x 18443 19443' '51820 -1 19443'; do
        read -r udp https admin <<<"$ports"
        check_ports_fixture "$udp" "$https" "$admin" 1.1.1.10 ''
        [ "$status" -ne 0 ]
        [[ $output == *"Ошибка:"* ]]
    done
}

@test "a recently closed TCP listener in TIME_WAIT is available for BearNet" {
    local port_file="$BATS_TEST_TMPDIR/time-wait-port"
    python3 - "$port_file" <<'PY' &
import socket
import sys
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    with open(sys.argv[1], "w") as port_file:
        port_file.write(str(server.getsockname()[1]))
    connection, _ = server.accept()
    connection.shutdown(socket.SHUT_RDWR)
    connection.close()
PY
    local server_pid=$!
    wait_for_file "$port_file"
    local port="$(<"$port_file")"
    python3 - "$port" <<'PY'
import socket
import sys
with socket.create_connection(("127.0.0.1", int(sys.argv[1]))) as connection:
    while connection.recv(1024):
        pass
PY
    wait "$server_pid"
    check_ports_fixture 51820 "$port" 19443 1.1.1.10 ''
    [ "$status" -eq 0 ]
}

@test "occupied UDP port fails only the real UDP probe" {
    start_socket_holder ipv4 udp
    check_ports_fixture "$HELD_PORT" 18443 19443 1.1.1.10 ''
    [ "$status" -ne 0 ]
    [[ $output == *"UDP"* ]]
}

@test "occupied HTTPS and admin TCP ports are both detected" {
    start_socket_holder ipv4 tcp
    check_ports_fixture 51820 "$HELD_PORT" 19443 1.1.1.10 ''
    [ "$status" -ne 0 ]
    [[ $output == *"HTTPS"* ]]

    start_socket_holder ipv4 tcp
    check_ports_fixture 51820 18443 "$HELD_PORT" 1.1.1.10 ''
    [ "$status" -ne 0 ]
    [[ $output == *"панел"* || $output == *"admin"* || $output == *"ADMIN"* ]]
}

@test "an active listener with SO_REUSEPORT is still occupied" {
    start_socket_holder ipv4 tcp 0 reuse
    check_ports_fixture 51820 "$HELD_PORT" 19443 1.1.1.10 ''
    [ "$status" -ne 0 ]
    [[ $output == *"HTTPS"* ]]
}

@test "IPv6-only checks probe real AAAA-family bindings" {
    start_socket_holder ipv6 tcp
    check_ports_fixture 51820 18443 "$HELD_PORT" '' 2606:4700:4700::10
    [ "$status" -ne 0 ]

    check_ports_fixture 51820 18443 19443 '' 2606:4700:4700::10
    [ "$status" -eq 0 ]
}

@test "an IPv4 occupant does not block an IPv6-only configuration" {
    start_socket_holder ipv4 tcp
    check_ports_fixture 51820 "$HELD_PORT" 19443 '' 2606:4700:4700::10
    [ "$status" -eq 0 ]
}

@test "UDP and TCP may share a number but shell input is never executed" {
    check_ports_fixture 18443 18443 19443 1.1.1.10 ''
    [ "$status" -eq 0 ]

    check_ports_fixture "51820;touch $BATS_TEST_TMPDIR/port-pwned" 18443 19443 1.1.1.10 ''
    [ "$status" -ne 0 ]
    [ ! -e "$BATS_TEST_TMPDIR/port-pwned" ]
}
