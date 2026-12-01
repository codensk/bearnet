#!/usr/bin/env python3
import argparse
import json
import pathlib
import re

MEASURED = "measured"
NOT_MEASURED = "not-measured"
UNVERIFIED = "unverified"
MIN_INTERVAL_MICROSECONDS = 900_000
MAX_INTERVAL_MICROSECONDS = 1_100_000


def read_json(path):
    return json.loads(path.read_text())


def rounded(value):
    return round(value) if isinstance(value, (int, float)) else None


def valid_receiver_total(total, duration):
    if not isinstance(total, dict) or total.get("sender") is not False:
        return False
    seconds = total.get("seconds")
    return (
        isinstance(seconds, (int, float))
        and duration - 0.5 <= seconds <= duration + 1.5
        and isinstance(total.get("bytes"), int)
        and isinstance(total.get("bits_per_second"), (int, float))
    )


def memory_samples(path, role):
    if not path.exists():
        return {}, False
    samples = {}
    complete = True
    hostname = role
    for line in path.read_text().splitlines():
        record = json.loads(line)
        elapsed = record.get("elapsed_seconds")
        value = record.get("memory_bytes")
        duration = record.get("duration_microseconds")
        hostname = record.get("host") or hostname
        if not isinstance(elapsed, int) or elapsed < 1:
            complete = False
            continue
        if not isinstance(value, int) or value < 0:
            value = None
            complete = False
        if not isinstance(duration, int) or not MIN_INTERVAL_MICROSECONDS <= duration <= MAX_INTERVAL_MICROSECONDS:
            complete = False
        samples[elapsed] = {
            "host": hostname,
            "role": record.get("role", role),
            "memory_bytes": value,
            "duration_microseconds": duration,
        }
    return samples, complete


def artifact_paths(raw, prefix, suffix, expected_profiles, kind):
    expected = set(range(expected_profiles))
    found = {}
    pattern = re.compile(rf"^{re.escape(prefix)}(\d+){re.escape(suffix)}$")
    for path in raw.iterdir():
        match = pattern.fullmatch(path.name)
        if match is None:
            continue
        index = int(match.group(1))
        if index not in expected:
            raise ValueError(f"unexpected {kind} artifact id {index}")
        if index in found:
            raise ValueError(f"duplicate {kind} artifact id {index}")
        if not path.is_file():
            raise ValueError(f"invalid {kind} artifact id {index}")
        found[index] = path
    missing = sorted(expected - found.keys())
    if missing:
        raise ValueError(f"missing {kind} artifact ids: {missing}")
    return [found[index] for index in sorted(found)]


def loaded_ping_samples(path, duration):
    text = path.read_text()
    transmitted = re.search(r"(\d+) packets transmitted", text)
    if not transmitted or int(transmitted.group(1)) != duration:
        raise ValueError(f"loaded connectivity has the wrong duration: {path.name}")
    replies = {}
    for match in re.finditer(r"icmp_seq=(\d+)[^\n]*time=([0-9.]+) ms", text):
        sequence = int(match.group(1))
        if sequence in replies:
            raise ValueError(f"duplicate loaded connectivity interval: {path.name}")
        replies[sequence] = round(float(match.group(2)) * 1000)
    if any(sequence < 1 or sequence > duration for sequence in replies):
        raise ValueError(f"missing or stale loaded connectivity interval: {path.name}")
    return {sequence - 1: value for sequence, value in replies.items()}


def validate_bounded_activity(receiver_progress, loaded_samples, duration, profile_index):
    required = (duration * 9 + 9) // 10
    receiver_active = 0
    loaded_active = 0
    receiver_gap = 0
    loaded_gap = 0
    for interval_index in range(duration):
        received = receiver_progress[interval_index]["receiver_bytes"]
        if received is None:
            raise ValueError(
                f"missing receiver progress for profile {profile_index} in interval {interval_index + 1}"
            )
        if received > 0:
            receiver_active += 1
            receiver_gap = 0
        else:
            receiver_gap += 1
        loaded = loaded_samples.get(interval_index)
        if loaded is not None:
            loaded_active += 1
            loaded_gap = 0
        else:
            loaded_gap += 1
        gap = max(receiver_gap, loaded_gap)
        if gap > 3:
            raise ValueError(f"inactivity gap of {gap} seconds for profile {profile_index}")
    if receiver_active == 0:
        raise ValueError(f"zero progress for profile {profile_index}")
    if receiver_active < required:
        raise ValueError(f"receiver progress below 90% for profile {profile_index}")
    if loaded_active < required:
        raise ValueError(f"loaded connectivity below 90% for profile {profile_index}")


def main(raw_directory, duration, expected_profiles):
    raw = pathlib.Path(raw_directory)
    client_paths = artifact_paths(raw, "iperf-", ".json", expected_profiles, "client")
    artifact_paths(raw, "iperf-server-", ".json", expected_profiles, "listener")
    loaded_paths = artifact_paths(raw, "loaded-ping-", ".log", expected_profiles, "loaded-ping")
    sessions_established = int((raw / "sessions-established").read_text())
    if sessions_established != expected_profiles:
        raise ValueError(
            f"stale sessions-established: expected {expected_profiles}, got {sessions_established}"
        )
    profile_count = expected_profiles
    intervals = []
    forward_bytes = 0
    forward_bps = 0
    lost_packets = 0
    observed_packets = 0
    forward_valid = profile_count > 0
    loss_valid = forward_valid
    receiver_progress = {}

    for client_path in client_paths:
        index = client_path.stem.rsplit("-", 1)[-1]
        server_path = raw / f"iperf-server-{index}.json"
        try:
            client = read_json(client_path)
            server = read_json(server_path)
            client_total = client["end"]["sum_received"]
            server_total = server["end"]["sum_received"]
        except (OSError, KeyError, TypeError, json.JSONDecodeError):
            forward_valid = False
            loss_valid = False
            continue
        if not valid_receiver_total(client_total, duration) or not valid_receiver_total(server_total, duration):
            forward_valid = False
            loss_valid = False
            continue
        if client_total["bytes"] != server_total["bytes"]:
            forward_valid = False
            loss_valid = False
            continue
        forward_bytes += server_total["bytes"]
        forward_bps += round(server_total["bits_per_second"])
        if not isinstance(server_total.get("lost_packets"), int) or not isinstance(server_total.get("packets"), int):
            loss_valid = False
        else:
            lost_packets += server_total["lost_packets"]
            observed_packets += server_total["packets"]

        server_intervals = server.get("intervals")
        if not isinstance(server_intervals, list):
            forward_valid = False
            continue
        profile_index = int(index)
        progress = []
        cumulative_bytes = 0
        receiver_progress[profile_index] = progress
        for interval_index, interval in enumerate(server_intervals):
            total = interval.get("sum", {})
            seconds = total.get("seconds")
            valid = (
                total.get("sender") is False
                and total.get("omitted") is False
                and isinstance(seconds, (int, float))
                and isinstance(total.get("bytes"), int)
                and isinstance(total.get("bits_per_second"), (int, float))
            )
            if valid:
                cumulative_bytes += total["bytes"]
            progress.append({
                "receiver_bytes": total["bytes"] if valid else None,
                "receiver_total_bytes": cumulative_bytes if valid else None,
            })
            while len(intervals) <= interval_index:
                intervals.append({"profiles": 0, "bits_per_second": 0, "bytes": 0, "durations": [], "valid": True})
            aggregate = intervals[interval_index]
            aggregate["profiles"] += 1
            if valid:
                aggregate["bits_per_second"] += round(total["bits_per_second"])
                aggregate["bytes"] += total["bytes"]
                aggregate["durations"].append(round(seconds * 1_000_000))
            else:
                aggregate["valid"] = False

    for profile_index in range(profile_count):
        progress = receiver_progress.get(profile_index, [])
        if len(progress) < duration:
            raise ValueError(f"missing receiver progress for profile {profile_index}")

    memory = {}
    memory_complete = True
    for role in ("client", "server"):
        samples, complete = memory_samples(raw / f"memory-{role}.jsonl", role)
        if len(samples) > duration:
            samples = {
                index: {**record, "elapsed_seconds": index}
                for index, (_, record) in enumerate(sorted(samples.items())[-duration:], 1)
            }
        memory[role] = samples
        memory_complete = memory_complete and complete and len(samples) >= duration

    rtt_values = []
    loaded_samples = {}
    for path in loaded_paths:
        profile_index = int(path.stem.rsplit("-", 1)[-1])
        replies = loaded_ping_samples(path, duration)
        loaded_samples[profile_index] = replies
        rtt_values.extend(replies.values())
    rtt_valid = len(loaded_samples) == profile_count and bool(rtt_values)
    for profile_index in range(profile_count):
        validate_bounded_activity(
            receiver_progress[profile_index],
            loaded_samples.get(profile_index, {}),
            duration,
            profile_index,
        )

    samples = []
    combined_memory_peak = None
    for index in range(duration):
        elapsed = index + 1
        interval = intervals[index] if index < len(intervals) else None
        interval_complete = (
            interval is not None
            and interval["valid"]
            and interval["profiles"] == profile_count
            and len(interval["durations"]) == profile_count
            and all(MIN_INTERVAL_MICROSECONDS <= value <= MAX_INTERVAL_MICROSECONDS for value in interval["durations"])
        )
        hosts = []
        combined_memory = 0
        sample_memory_complete = True
        for role in ("client", "server"):
            record = memory[role].get(elapsed)
            if record is None:
                hostname = next(iter(memory[role].values()), {}).get("host", role)
                value = None
                sample_memory_complete = False
            else:
                hostname = record["host"]
                value = record["memory_bytes"]
                if value is None:
                    sample_memory_complete = False
            hosts.append({"host": hostname, "role": role, "memory_bytes": value})
            if value is not None and combined_memory is not None:
                combined_memory += value
            else:
                combined_memory = None
        if combined_memory is not None:
            combined_memory_peak = max(combined_memory_peak or 0, combined_memory)
        if not sample_memory_complete:
            combined_memory = None
        profile_progress = []
        for profile_index in range(profile_count):
            progress = receiver_progress.get(profile_index, [])
            receiver = progress[index] if index < len(progress) else {}
            profile_progress.append({
                "profile_id": profile_index,
                "receiver_bytes": receiver.get("receiver_bytes"),
                "receiver_total_bytes": receiver.get("receiver_total_bytes"),
                "loaded_rtt_microseconds": loaded_samples.get(profile_index, {}).get(index),
            })
        samples.append({
            "elapsed_seconds": elapsed,
            "duration_microseconds": round(sum(interval["durations"]) / len(interval["durations"])) if interval_complete else None,
            "forward_bits_per_second": interval["bits_per_second"] if interval_complete else None,
            "reverse_bits_per_second": None,
            "forward_bytes": interval["bytes"] if interval_complete else None,
            "reverse_bytes": None,
            "memory_bytes": combined_memory,
            "memory_by_host": hosts,
            "profile_progress": profile_progress,
        })

    if not forward_valid or len(intervals) < duration:
        forward_status = UNVERIFIED
        overall_forward_bps = None
        overall_forward_bytes = None
    else:
        forward_status = MEASURED
        overall_forward_bps = forward_bps
        overall_forward_bytes = forward_bytes

    memory_by_host = []
    for role in ("client", "server"):
        values = [record["memory_bytes"] for record in memory[role].values() if record["memory_bytes"] is not None]
        host = next(iter(memory[role].values()), {}).get("host", role)
        complete = memory_complete and len(values) >= duration
        memory_by_host.append({
            "host": host,
            "role": role,
            "memory_bytes": max(values) if values else None,
            "status": MEASURED if complete else UNVERIFIED,
        })
    if not memory_complete:
        combined_memory_peak = None

    aggregate = {
        "sessions_established": sessions_established,
        "throughput": {
            "forward_bits_per_second": overall_forward_bps,
            "reverse_bits_per_second": None,
            "forward_bytes": overall_forward_bytes,
            "reverse_bytes": None,
            "forward_status": forward_status,
            "reverse_status": NOT_MEASURED,
        },
        "loss": {
            "packets": lost_packets if loss_valid and observed_packets > 0 else None,
            "basis_points": round(lost_packets * 10_000 / observed_packets) if loss_valid and observed_packets > 0 else None,
            "status": MEASURED if loss_valid and observed_packets > 0 else UNVERIFIED,
        },
        "rtt_microseconds": round(sum(rtt_values) / len(rtt_values)) if rtt_valid else None,
        "rtt_status": MEASURED if rtt_valid else UNVERIFIED,
        "rtt_scope": "under-load" if rtt_valid else None,
        "memory_bytes": combined_memory_peak,
        "memory_status": MEASURED if memory_complete else UNVERIFIED,
        "memory_by_host": memory_by_host,
        "samples": samples,
    }
    (raw / "aggregate.json").write_text(json.dumps(aggregate, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("raw_directory")
    parser.add_argument("duration", type=int)
    parser.add_argument("--expected-profiles", type=int, required=True)
    arguments = parser.parse_args()
    if not 1 <= arguments.expected_profiles <= 100 or arguments.duration < 1:
        parser.error("expected profiles must be in 1..=100 and duration must be positive")
    try:
        main(arguments.raw_directory, arguments.duration, arguments.expected_profiles)
    except ValueError as error:
        raise SystemExit(f"artifact validation failed: {error}") from error
