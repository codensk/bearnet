# BearNet UDP load and performance harness

## Scope

`bearnet-load` and `tests/load/run-udp.sh` provide reproducible functional load and a versioned benchmark report. They do not, by themselves, establish the design target of 100 active profiles at 1 Gbit/s for 15 minutes. That claim requires the distributed, real-hardware procedure below and suitable reference hardware.

The checked-in `tests/load/udp-100.toml` is a 15-second namespace smoke configuration. It uses 100 profiles, MTU 1280 bytes, one stream per profile, and `Noise_IK_25519_ChaChaPoly_BLAKE2s`. The default iperf3 UDP rate is 100 Kbit/s per profile; `BEARNET_LOAD_RATE` can override it for an explicitly non-reference run.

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

Every long-running workload starts in its own process group. `EXIT`/`INT`/`TERM` cleanup applies a two-second TERM deadline, escalates to KILL, stops both parents and namespaced children, removes namespaces/veth links and policy rules, and deletes private profiles. Public registries, raw measurements, `report.json`, and `summary.txt` remain in `tests/load/.runtime/results-<pid>`.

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

- `raw/iperf-N.json` is the untouched per-profile iperf3 JSON, including one-second intervals.
- `raw/ping-N.log` retains the session-connectivity and RTT evidence.
- `raw/memory.jsonl` records summed client/server RSS once per second.
- `raw/aggregate.json` is the typed, nonsecret input to report generation.
- `report.json` is the versioned schema-1 report; no raw object is merged into it, so unexpected raw fields are rejected without echoing their values.

Top-level report members are `schema_version`, `status`, `host`, `configuration`, `sessions_established`, `throughput`, `loss`, `rtt_microseconds`, `memory_bytes`, and `samples`. Host inventory includes kernel, CPU model/count, RAM, NIC, NIC speed, and NIC MTU. Configuration includes real endpoints, tunnel MTU, cipher, streams, profile count, duration, and target rate.

Units are explicit in field names: bytes (`*_bytes`), bits per second (`*_bits_per_second`), microseconds (`rtt_microseconds`), seconds (`duration_seconds`, `elapsed_seconds`), and loss basis points (`loss.basis_points`). One basis point is 0.01%. `memory_bytes` is the maximum sampled sum of process RSS, not a system-wide allocation proof. Smoke RTT is the mean of the per-profile ping averages during session startup. UDP loss is reported by iperf3, not inferred from BearNet counter gaps. Reverse fields are zero in this forward-only smoke, not a reverse-throughput measurement.

## Real-host distributed and formal procedure

Use three dedicated, freshly provisioned Linux hosts: client, BearNet server, and Internet endpoint. Each needs the repository, built workspace binaries, the same formal TOML, and the namespace-test capabilities/prerequisites. Start from `udp-100.toml`, but set:

- `mode = "distributed"` and `duration_seconds = 900`;
- `server_listen` and `client_endpoint` to the server's real UDP address;
- `test_endpoint` to the Internet host's real test IPv4 address;
- 100 profiles, the desired MTU/streams, and a target of at least 1,000,000,000 bits/s.

The dedicated network must already route and return traffic between the server and Internet endpoint for the profile subnet. The harness deliberately does not alter default routes, forwarding sysctls, or NAT on real hosts. Configure those separately as part of the disposable reference topology. Only test TUN addresses, `/32` profile routes, and client source-policy rules are managed by the harness.

Generate once and securely copy `tests/load/.runtime/distributed-generated` to the same path on the client and server hosts. The Internet role needs no identities. On each host, formal preflight refuses links below 2.5 Gbit/s, fewer than four cores, less than 8 GiB RAM, fewer than 100 profiles, non-distributed mode, or durations below 900 seconds:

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

The Internet role's one-shot listeners exit after their tests. Stop the server role with Ctrl-C after the client writes its report. Private copied profiles are removed by each role's cleanup; remove the administrator's original generated private bundle as well. A result is formal only when all three real hosts pass preflight and the full 900-second run meets the target without crashes, unbounded memory growth, or unexplained session degradation.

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

Client pacing no longer adapts to unauthenticated data-path delay. Authentic telemetry would be required to restore meaningful delay feedback. These are functional Linux/arm64 namespace measurements, not external-network or formal-hardware results.

## Verified 100-profile smoke baseline

The final Linux/arm64 Docker smoke established all 100 profiles and produced 15 per-second samples. Actual summary:

```text
sessions_established: 100
forward_bits_per_second: 10020356
reverse_bits_per_second: 0 (not measured)
loss_packets: 0
loss_basis_points: 0
rtt_microseconds: 4034650
peak_memory_bytes: 507916288
```

The run left zero non-zombie test processes, no namespaces, and no private profile directory. This 15-second, rate-limited smoke is not a 1 Gbit/s claim. Native x86_64 Linux, external networks, and the distributed real-host roles were not available for live verification in this environment.
