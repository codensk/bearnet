# Real Linux UDP tunnel test

`tests/e2e/udp-vpn.sh` exercises the `bearnet-cli` and `bearnet-server` binaries with real Linux TUN devices and network namespaces. It does not emulate IP packets in userspace.

## What it verifies

The harness creates only three namespaces: a test client, the BearNet server, and an Internet endpoint. Two veth pairs connect client → server → Internet. The client has no default route. Only `10.200.0.2/32` and `fd00:200::2/128` are routed through its BearNet TUN device.

The test performs the following checks:

- IPv4 and IPv6 ping and TCP HTTP requests reach the Internet namespace through the tunnel. Each marked HTTP exchange must increase both directional BearNet datagram counts in a live outer capture.
- Every tcpdump starts with a five-second readiness deadline and is checked for unexpected exit and missing/nonzero drop diagnostics. Binary pcap parsing validates outer IPv4/UDP/51820 framing and BearNet hello/data sizes; direct outer IPv6 and non-BearNet IPv4 are rejected.
- Cleartext detection rejects HTTP request/response markers in captured payloads. A marked negative control must produce the dedicated detection status, and detector/read failures never count as a pass.
- A short, rate-limited direct iperf3 run proves that the exact leak filter sees direct client packets before any zero-leak assertion. A separate direct-routed 10-second IPv4 baseline is then recorded, and its temporary `/32` route is removed before tunnel traffic.
- The harness sources `tests/e2e/.runtime/env` and runs `iperf3 -c "$BEARNET_TEST_ENDPOINT" -t 10` in the client namespace, then repeats it with `--reverse`.
- A fresh, ready leak capture is established before killing the server. Both protected routes still select TUN, no default route exists, ping and HTTP fail, and the capture contains zero direct client-to-Internet packets. Failed `ip` or capture commands always fail the test.
- Predictable private DER/config/profile URLs must return HTTP 404; the document root contains only `index.html`.

The baseline and tunnel numbers describe only this disposable namespace topology. They are not a production throughput result and do not verify the later 100-profile, 1 Gbit/s, 15-minute target. The measured forward/reverse diagnosis, subsequent baseline, and reproducible load harness are documented in `performance.md`.

## Native Linux

Use a disposable Linux machine or VM, not a host whose routes or firewall matter. Root must have `CAP_NET_ADMIN`, `CAP_NET_RAW`, and `CAP_SYS_ADMIN`; `/dev/net/tun` must exist and IPv6 must be enabled. The script also requires `ip`, `iptables`, `ip6tables`, `sysctl`, `tcpdump`, `ping`, `curl`, `python3`, `iperf3`, `openssl`, `ss`, `timeout`, `ps`, and `awk`.

On Debian/Ubuntu, the package prerequisites are:

```bash
apt-get update
apt-get install -y --no-install-recommends \
  iproute2 iptables iputils-ping curl tcpdump iperf3 python3 openssl procps
```

Build and run from the repository root:

```bash
cargo test -p bearnet-cli
bash tests/e2e/lib/capture_tests.sh
cargo build --workspace
sudo tests/e2e/udp-vpn.sh
```

For a shorter development iteration only, `BEARNET_IPERF_DURATION=1` changes each iperf3 run to one second. Acceptance runs use the default 10 seconds.

## Disposable Docker Linux/arm64 environment

On macOS, run the entire test inside a new container. Do not use an application container. The following pattern uses `docker create` plus `docker start`, grants only the required capabilities, and cleans up its own container and network:

```bash
container=bearnet-e2e-$$
network=bearnet-e2e-$$
cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker network create "$network"
docker create --name "$container" --platform linux/arm64 \
  --network "$network" \
  --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN \
  --device /dev/net/tun rust:bookworm sleep infinity
docker start "$container"
docker exec "$container" sh -c 'apt-get update && \
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  shellcheck iproute2 iptables iputils-ping curl tcpdump iperf3 python3 openssl procps'
docker exec "$container" mkdir -p /src
tar --exclude='.DS_Store' --exclude='target' -cf - \
  Cargo.toml Cargo.lock rust-toolchain.toml crates tests/e2e | \
  docker exec -i "$container" tar -xf - -C /src
```

Docker Desktop can mount `/proc/sys` read-only. Remount it read-write only inside this disposable container so the new network namespaces can enable forwarding:

```bash
docker exec "$container" mount -o remount,rw /proc/sys
docker exec "$container" sh -c 'cd /src && \
  shellcheck tests/e2e/udp-vpn.sh tests/e2e/lib/netns.sh \
    tests/e2e/lib/capture.sh tests/e2e/lib/capture_tests.sh && \
  cargo test -p bearnet-cli && bash tests/e2e/lib/capture_tests.sh && \
  cargo build --workspace && tests/e2e/udp-vpn.sh'
```

## Artifacts, secrets, and cleanup

The script writes `BEARNET_TEST_ENDPOINT=10.200.0.2` to the git-ignored `tests/e2e/.runtime/env`. The file is non-secret and user-readable so the subsequent harness command can source it. The exact command is executed by `ip netns exec` in the client namespace; running iperf3 directly on the host after namespace cleanup is not supported.

Other `.runtime` files contain iperf3 output, packet captures, and process logs. Generated X25519 identities and the client/server configuration live only in a mode-0700 `.runtime/work-<pid>` directory. Python serves a separate `.runtime/http-<pid>` directory containing only `index.html`; both directories are removed on exit.

Process stopping uses a two-second TERM deadline, escalates to KILL, and still continues namespace and secret cleanup on failure. The CLI keeps its retained outbound packet, inbound reception, TUN writes, and Ctrl-C selectable during backpressure and blocked TUN writes. A bounded 64-packet FIFO sits between `recv_ip` and the TUN writer: reception continues while the writer is blocked and the queue has room, a complete write pops the oldest packet, and a full queue applies backpressure without unbounded allocation. `tests/e2e/lib/capture_tests.sh` provides focused negative controls for capture/readiness failures, route inspection, cleartext detection, frame shapes, and TERM→KILL behavior; Rust integration tests use fake devices to exercise cancellation and inbound draining, including reception of a second packet while the first write remains blocked.

The script never changes the macOS host default route or any host default route; its only direct client route is the temporary, test-specific baseline `/32` described above.
