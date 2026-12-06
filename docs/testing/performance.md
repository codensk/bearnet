# BearNet UDP load and performance harness

## Scope

`bearnet-load` and `tests/load/run-udp.sh` provide reproducible functional load and a versioned benchmark report. They do not, by themselves, establish the design target of 100 active profiles at 1 Gbit/s for 15 minutes. That claim requires the distributed, real-hardware procedure below and suitable reference hardware.

The checked-in `tests/load/udp-100.toml` is a 15-second namespace smoke configuration. It uses 100 profiles, MTU 1280 bytes, one stream per profile, 10,000,000 offered bits/s in aggregate, and `Noise_IK_25519_ChaChaPoly_BLAKE2s`. Duration, profiles, streams, and offered load are read from validated TOML. Explicit CLI duration/profile overrides must match it; there is no independent environment rate override. The per-stream iperf3 rate is `offered_bits_per_second / (profiles × streams)` and must divide exactly.

## HTTPS transport measurements

`tests/e2e/https-vpn.sh` records the direct-routed and HTTPS-only iperf3 results separately and reports ping loss/RTT separately from TCP retransmissions. The HTTPS path includes TLS 1.3, Caddy, WebSocket framing, the gateway relay, and the existing UDP data plane. TCP-over-TCP and WebSocket/TCP head-of-line blocking can reduce throughput or increase latency, especially under loss.

HTTPS results describe only the disposable namespace run and are never compared as equivalent to UDP or presented as satisfying the formal 1 Gbit/s target. That target remains UDP-specific and still requires the distributed, real-hardware procedure below. `BEARNET_IPERF_DURATION=1` is for development only; recorded acceptance measurements use the default 10 seconds.

The verified Task 6 Ubuntu 24.04 x86_64 run used Rust 1.100.1, Caddy 2.10.2, and a disposable privileged Docker container for namespace isolation:

| Path | Sender interval | Receiver interval | Sender bitrate | Receiver bitrate | TCP retransmissions |
| --- | --- | --- | ---: | ---: | ---: |
| Direct routed | 10.00 s | 10.00 s | 30.9 Gbit/s | 30.9 Gbit/s | 272 |
| HTTPS-only tunnel | 10.00 s | 10.60 s | 10.3 Mbit/s | 7.98 Mbit/s | 0 |

The subsequent five-packet IPv4 check had 0% loss and `3.821/19.686/81.593/30.957 ms` min/average/max/mdev RTT. This was a post-iperf check, not an under-load RTT claim. The direct run's 272 retransmissions and the HTTPS run's zero retransmissions are reported separately from ICMP loss. Exact output is retained in the Task 6 report evidence.

## Profile generation and artifact separation

From the repository root:

```bash
cargo build --workspace
bearnet-load --config tests/load/udp-100.toml
```

The default output is `tests/load/.runtime/generated`. An explicit new directory can be selected with `--output-dir`. Generation refuses to reuse an existing directory and removes partial output after an error.

- `private/client-NNN.bearnet` files contain generated client identities and are mode 0600 in a mode-0700 directory.
- `private/server.toml` contains the generated server identity and public client registrations; it is private runtime material.
- `public-registry.json` contains only the server public key, UDP endpoint, profile UUIDs, profile public keys, and tunnel IPs. It has no private-key fields.

All generated identities are disposable test material. Do not serve the generated directory over HTTP or reuse its identities in production.

## Namespace smoke

Build and run on a disposable Linux host with the prerequisites in `linux-e2e.md`:

```bash
cargo test -p bearnet-load
shellcheck tests/load/run-udp.sh
sudo tests/load/run-udp.sh --clients 100 --duration 15s --smoke
```

The runner creates only the client, server, and Internet namespaces. Each profile has its own TUN, client process, inner IPv4 address, source-based policy route, iperf3 control port, and raw JSON result. Clients have no default route. The runner never changes the host default route.

Every long-running workload starts in its own process group. `EXIT`/`INT`/`TERM` cleanup applies a two-second TERM deadline, escalates to KILL, stops both parents and namespaced children, removes namespaces/veth links and policy rules, and deletes private profiles. Distributed traps are installed before preflight or binary checks. Every cleanup failure makes the final status nonzero, and `PASS` is printed only after all cleanup succeeds. Public registries, raw measurements, `report.json`, and `summary.txt` remain in `tests/load/.runtime/results-<pid>`.

### Disposable Linux/arm64 Docker smoke

On macOS, run the complete test in a new container, not on the host network stack:

```bash
container=bearnet-load-$$
network=bearnet-load-$$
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
  Cargo.toml Cargo.lock rust-toolchain.toml crates tests | \
  docker exec -i "$container" tar -xf - -C /src
docker exec "$container" mount -o remount,rw /proc/sys
docker exec "$container" sh -c 'cd /src && cargo build --workspace && \
  tests/load/run-udp.sh --clients 100 --duration 15s --smoke'
```

The `/proc/sys` remount is confined to the disposable container. Remove the container and network afterward; this also removes any zombie entries whose parent is the container's minimal PID 1.

## Raw measurements and JSON schema

The results directory separates `raw/` from the human-readable `summary.txt`:

- `raw/iperf-N.json` is the untouched client iperf3 JSON. Receiver end totals come from `end.sum_received` with `sender: false`, never sender-side `end.sum`.
- `raw/iperf-server-N.json` is the listener-side JSON used for receiver intervals and totals. On separate hosts the Internet role writes it to `tests/load/.runtime/internet-receiver`, and the client securely retrieves it before aggregation. Each interval must have `sender: false`, valid direction, complete duration, and receiver totals that match the client.
- `raw/ping-N.log` proves startup session connectivity only. `raw/loaded-ping-N.log` measures RTT during iperf3 and must show loaded connectivity in at least 90% of `icmp_seq`/one-second intervals with no connectivity gap longer than 3 seconds. Isolated packet loss is tolerated; a stalled profile is not.
- `raw/tunnel-status.jsonl` is written by the per-second monitor that checks every client tunnel PID and the local server PID. Any tunnel exit fails the run instead of allowing zero-progress artifacts to pass.
- `raw/memory-client.jsonl` and `raw/memory-server.jsonl` record host-scoped, role-scoped RSS against one-second deadlines anchored to the previous actual sample; process-read time is subtracted from each sleep instead of added to it. An actual overrun invalidates its sample and never causes a shortened catch-up interval. A distributed client retrieves the server file from the server role.
- `raw/aggregate.json` is the typed, nonsecret input to report generation.
- `report.json` is the versioned schema-3 report; no raw object is merged into it, so unexpected raw fields are rejected without echoing their values.

Top-level report members are `schema_version`, `status`, `host`, `configuration`, `sessions_established`, `throughput`, `loss`, `rtt_microseconds`, `rtt_status`, `rtt_scope`, `memory_bytes`, `memory_status`, `memory_by_host`, and `samples`. Host inventory includes kernel, CPU model/count, RAM, NIC, NIC speed, and NIC MTU. Configuration includes real endpoints, tunnel MTU, cipher, streams, offered/target rates, profile count, and duration.

Units are explicit in field names: bytes (`*_bytes`), bits per second (`*_bits_per_second`), microseconds (`rtt_microseconds`, `duration_microseconds`), seconds (`duration_seconds`, `elapsed_seconds`), and loss basis points (`loss.basis_points`). One basis point is 0.01%. `memory_bytes` is the maximum complete sampled sum of client/server process RSS, not a system-wide allocation proof. Every sample also carries `memory_by_host`; missing host data makes the combined value `null`. RTT is the mean of loaded ping replies with `rtt_scope: "under-load"`. UDP loss is reported by iperf3, not inferred from BearNet counter gaps.

Unmeasured reverse throughput is `null` with `reverse_status: "not-measured"`. Missing loss, RTT, or memory is `null` with `unverified`, never a fabricated zero. A measured zero loss remains `0` with `status: "measured"`. Reports contain exactly the configured number of samples; a trailing partial iperf3 interval beyond that duration is excluded, while missing or partial intervals inside the configured window remain fatal. Every sample contains `profile_progress`: exact profile IDs, interval `receiver_bytes`, cumulative `receiver_total_bytes`, and `loaded_rtt_microseconds` when a reply was received. For every expected profile, receiver progress and loaded connectivity must each occur in at least 90% of intervals, and neither inactivity nor loaded-connectivity gaps may exceed 3 seconds. Isolated loss is not inactivity; zero-progress profiles and gaps over 3 seconds remain hard failures. Smoke `PASS` requires complete measured receiver, per-profile bounded activity, loss, loaded-RTT, and client/server memory evidence; incomplete evidence fails before `PASS`.

`aggregate.py --expected-profiles` always comes from validated TOML, never from the number of files present. Client, listener, and loaded-ping artifacts must each contain exactly IDs `0..expected-1`. Missing, duplicate (including leading-zero aliases), unexpected, or non-file artifacts, stale `sessions-established`, zero receiver progress, sub-90% activity, and inactivity or loaded-connectivity gaps over 3 seconds are rejected before report generation. Isolated missing replies are allowed within those bounds. Thus 99 complete profiles, or 99 productive profiles plus one zero-progress profile, cannot satisfy a 100-profile configuration.

## Real-host distributed and formal procedure

`tests/load/run-reference.sh` wraps the existing distributed UDP runner and requires a synchronized clock. Supply `--config`, `--nic` and `--role` on each reference host. `--dry-run` checks prerequisites and leaves throughput `UNVERIFIED`. The existing HTTPS smoke harness remains the entry point for small HTTPS runs. The distributed HTTPS measurement remains pending.

Use three dedicated, freshly provisioned Linux hosts: client, BearNet server, and Internet endpoint. Each needs the repository, built workspace binaries, the same formal TOML, and the namespace-test capabilities/prerequisites. Start from `udp-100.toml`, but set:

- `mode = "distributed"` and `duration_seconds = 900`;
- `server_listen` and `client_endpoint` to the server's real UDP address;
- `test_endpoint` to the Internet host's real test IPv4 address;
- exactly 100 profiles, exactly 900 seconds, the desired MTU/streams, `offered_bits_per_second` covering `profiles × streams`, and offered/target rates of at least 1,000,000,000 bits/s.

The dedicated network must already route and return traffic between the server and Internet endpoint for the profile subnet. The harness deliberately does not alter default routes, forwarding sysctls, or NAT on real hosts. Configure those separately as part of the disposable reference topology. Only test TUN addresses, `/32` profile routes, and client source-policy rules are managed by the harness.

Generate once and securely copy `tests/load/.runtime/distributed-generated` to the same path on the client and server hosts. The Internet role needs no identities. On each host, formal preflight refuses links below 2.5 Gbit/s, fewer than four cores, less than 8 GiB RAM, anything other than exactly 100 profiles/900 seconds, non-distributed mode, or offered load below target:

```bash
bearnet-load preflight --config tests/load/formal.toml --nic eth0 --formal
```

Run one role per host, substituting the actual config and NIC:

```bash
# Internet host
sudo tests/load/run-udp.sh --config tests/load/formal.toml \
  --clients 100 --duration 900s --distributed --role internet --nic eth0 --formal

# BearNet server host
sudo tests/load/run-udp.sh --config tests/load/formal.toml \
  --clients 100 --duration 900s --distributed --role server --nic eth0 --formal

# Client host, after the other roles are ready
sudo tests/load/run-udp.sh --config tests/load/formal.toml \
  --clients 100 --duration 900s --distributed --role client --nic eth0 --formal
```

Set `BEARNET_LOAD_INTERNET_SSH` (for example `root@internet`) and `BEARNET_LOAD_INTERNET_ROOT` on the client. Listener JSON is retrieved from `$BEARNET_LOAD_INTERNET_ROOT/tests/load/.runtime/internet-receiver/iperf-server-*.json` using `scp -q -o BatchMode=yes -o StrictHostKeyChecking=yes`. Host keys must already be provisioned and verified; passwords and other secrets are neither accepted nor logged. As an alternative, `BEARNET_LOAD_INTERNET_RECEIVER_DIR` may name an explicitly verified pre-copied local directory. It must not be a symlink and every expected listener file must be a regular, non-symlink file; the aggregator still rejects unexpected IDs.

Set `BEARNET_LOAD_SERVER_SSH` (for example `root@server`) and `BEARNET_LOAD_SERVER_ROOT` (the repository path) on the client so it can retrieve `tests/load/.runtime/server-memory.jsonl` after load using `scp -q -o BatchMode=yes -o StrictHostKeyChecking=yes`. The server samples continuously until cleanup, and aggregation uses the latest duration-sized window so startup time cannot displace the client's loaded measurement window. `BEARNET_LOAD_SERVER_MEMORY_FILE` may instead name an explicitly verified regular, non-symlink pre-copied local file. Host keys must already be provisioned and verified; passwords and other secrets are neither accepted nor logged. Missing server memory remains `null` and prevents formal acceptance.

The Internet role's one-shot listeners exit after their tests. Stop the server role with Ctrl-C after the client writes its report. Private copied profiles are removed by each role's cleanup; remove the administrator's original generated private bundle as well. A formal `PASS` requires all real hosts to pass preflight plus exactly 900 complete one-second receiver samples, exact evidence for all 100 profiles with receiver progress and loaded connectivity in at least 90% of intervals and no inactivity or loaded-connectivity gap over 3 seconds, at least 1 Gbit/s receiver-side aggregate, measured receiver loss, loaded RTT, live tunnel processes, and complete client/server memory samples. Isolated loss is not inactivity; zero-progress profiles and gaps over 3 seconds are hard failures. Short samples, zero/stale activity, low receiver throughput, mismatched execution, tunnel exit, or missing measurements return failure/unverified without printing `PASS`.

## Measured forward/reverse diagnosis and baseline

The unchanged Task 7 topology was rerun before any performance-sensitive change:

| Direction | Sender | Receiver |
| --- | ---: | ---: |
| Direct routed baseline | 110 Gbit/s | 110 Gbit/s |
| Tunnel forward | 1.00 Mbit/s | 596 Kbit/s |
| Tunnel reverse | 17.5 Mbit/s | 16.2 Mbit/s |

A bounded outbound-FIFO experiment passed its unit regression but reached only 1.19 Mbit/s forward, so it was reverted rather than retained as a guess. Container-only diagnostic instrumentation then showed a 226 microsecond heuristic data-path sample lowering the RTT baseline. Ordinary 1.3–1.7 ms replies subsequently looked like sustained delay and cut client pacing repeatedly from 4,194,304 to 65,536 bytes/s. The reverse server path did not apply these samples.

BearNet v1 has no ACK frames. The measured fix therefore stops passing heuristic data-path RTT to `on_ack_sample`; heuristic RTT remains reported as a metric, and protocol pacing/backpressure remain intact. The regression `heuristic_data_rtt_does_not_reduce_pacing_rate` failed at 5,120 versus 6,400 bytes/s before the fix and passes afterward. The subsequent unchanged E2E measured:

| Direction | Sender | Receiver |
| --- | ---: | ---: |
| Direct routed baseline | 110 Gbit/s | 110 Gbit/s |
| Tunnel forward | 9.92 Mbit/s | 8.77 Mbit/s |
| Tunnel reverse | 16.1 Mbit/s | 14.4 Mbit/s |

Client pacing no longer adapts to arbitrary data-path replies. The final implementation adds authenticated Ping/Pong path telemetry inside the existing AEAD session: matching nonces provide RTT samples, bounded reorder-tolerant timeouts provide loss evidence, and unsent/local-backpressure probes are cancelled without an outcome. This restored production delay/loss adaptation without reinstating heuristic `on_ack_sample` feedback. These are functional Linux/arm64 namespace measurements, not external-network or formal-hardware results.

## Historical Linux/arm64 smoke baseline

The earlier Linux/arm64 Docker smoke established all 100 profiles and produced 15 complete receiver samples. Historical schema-2 summary:

```text
sessions_established: 100
offered_bits_per_second: 10000000
receiver_forward_bits_per_second: 10017151
receiver_reverse_bits_per_second: null (not-measured)
loss_packets: 0 (measured)
loss_basis_points: 0 (measured)
loaded_rtt_microseconds: 3323 (measured under load)
peak_memory_bytes: 508137472 (client and server scopes, measured)
```

That historical run left zero test processes, no namespaces, and no private profile directory. It was not a 1 Gbit/s claim.

## Final Ubuntu x86_64 smoke (schema 3)

The final verified Ubuntu 24.04 x86_64 run used schema 3 with per-profile activity evidence:

```text
sessions_established: 100
samples: 15
receiver_forward_bits_per_second: 9980027
loss_packets: 0
loaded_rtt_microseconds: 22615
peak_memory_bytes: 647622656
```

Every profile showed 15/15 receiver-progress seconds, at least 14/15 loaded replies, and a maximum loaded-connectivity gap of one second. The full Ubuntu workspace suite passed 181/181 tests, and real IPv4/IPv6 E2E, ciphertext and no-leak controls passed. Remote containers, networks, namespaces, processes, source and runtime files were removed and verified absent.

This is functional x86_64 evidence, not a distributed 900-second or 1 Gbit/s result. The reference host did not meet the formal 8 GB RAM / 2.5 Gbit/s requirement. Local Docker container/network cleanup remains unconfirmed because the local daemon is unavailable; it is not claimed as completed.
