import argparse
import json
import sys


COUNTERS = (
    "rss_bytes", "fd_count", "sessions", "queue_depth", "quota_bytes",
    "duplicate_ips", "stale_sessions", "revoked_sessions", "direct_packets", "private_log_fields",
)
ZERO = COUNTERS[5:]
RESOURCE_FIELDS = COUNTERS[:4]


def validate(samples, budgets, expected_samples):
    previous_quota = 0
    for index, sample in enumerate(samples, start=1):
        if not isinstance(sample, dict) or set(sample) != {"sample", *COUNTERS}:
            raise ValueError(f"sample {index}: unexpected or missing fields")
        if any(type(value) is not int or value < 0 for value in sample.values()):
            raise ValueError(f"sample {index}: values must be nonnegative integers")
        if sample["sample"] != index:
            raise ValueError(f"sample {index}: missing, duplicate or out-of-order sample")
        for field, limit in budgets.items():
            if sample[field] > limit:
                raise ValueError(f"sample {index}: {field} exceeded its budget")
        for field in ZERO:
            if sample[field] != 0:
                raise ValueError(f"sample {index}: {field} was nonzero")
        if sample["quota_bytes"] < previous_quota:
            raise ValueError(f"sample {index}: cumulative quota counters decreased")
        previous_quota = sample["quota_bytes"]
    if len(samples) != expected_samples:
        raise ValueError("incomplete sampling window")


def self_test():
    budgets = {field: 100 for field in RESOURCE_FIELDS}
    good = {"sample": 1, **dict.fromkeys(COUNTERS, 0), "quota_bytes": 20}
    later = {**good, "sample": 2}
    validate([good, later], budgets, 2)
    changes = {**dict.fromkeys(budgets, 101), **dict.fromkeys(ZERO, 1), "quota_bytes": 19, "sample": 3}
    for field, value in changes.items():
        try:
            validate([good, {**later, field: value}], budgets, 2)
        except ValueError:
            continue
        raise ValueError(f"self-test failed to detect {field}")
    try:
        validate([good], budgets, 2)
    except ValueError:
        return
    raise ValueError("self-test failed to detect an incomplete window")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--samples", type=argparse.FileType("r"))
    parser.add_argument("--expected-samples", type=int)
    for field in RESOURCE_FIELDS:
        parser.add_argument(f"--max-{field.replace('_', '-')}", type=int)
    args = parser.parse_args()
    try:
        if args.self_test:
            self_test()
            print("Soak invariant detector self-test passed")
            return
        budgets = {field: getattr(args, f"max_{field}") for field in RESOURCE_FIELDS}
        if args.samples is None or not args.expected_samples or args.expected_samples < 1 or any(
            value is None or value < 1 for value in budgets.values()
        ):
            parser.error("provide a sample stream, window length and positive resource budgets")
        samples = []
        while line := args.samples.readline(4097):
            if len(line) > 4096 or len(samples) >= args.expected_samples:
                raise ValueError("sample or sample count exceeds its limit")
            samples.append(json.loads(line))
        validate(samples, budgets, args.expected_samples)
    except (ValueError, OSError) as error:
        print(f"Soak invariant check failed: {error}", file=sys.stderr)
        raise SystemExit(1) from None
    print(f"Validated {args.expected_samples} soak samples")


if __name__ == "__main__":
    main()
