from __future__ import annotations

import argparse
import random
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import DEFAULT_DROP_RATES, PAYLOADS, TCP_IP_HEADER_BYTES, write_csv


FIELDS = [
    "drop_rate",
    "average_latency_ms",
    "p95_latency_ms",
    "received_packets",
    "delivery_rate",
    "payload_bytes",
    "overhead_estimate",
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--drop-rates", type=float, nargs="+", default=DEFAULT_DROP_RATES)
    parser.add_argument("--output", default="results/tcp_results.csv")
    return parser.parse_args()


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round((len(ordered) - 1) * p)))
    return ordered[index]


def run_trial(drop_rate: float, seed: int) -> dict[str, float]:
    rng = random.Random(seed)
    latencies: list[float] = []
    payload_bytes = sum(len(payload) for payload in PAYLOADS)
    retransmission_events = 0

    for _payload in PAYLOADS:
        latency_ms = 10.0 + rng.uniform(0.0, 2.0)
        if rng.random() < drop_rate:
            retransmission_events += 1
            latency_ms += 40.0 + rng.uniform(0.0, 20.0)
        latencies.append(latency_ms)

    received_packets = len(PAYLOADS)
    overhead_estimate = (len(PAYLOADS) + retransmission_events) * TCP_IP_HEADER_BYTES
    return {
        "average_latency_ms": statistics.fmean(latencies) if latencies else 0.0,
        "p95_latency_ms": percentile(latencies, 0.95),
        "received_packets": received_packets,
        "delivery_rate": 1.0,
        "payload_bytes": payload_bytes,
        "overhead_estimate": overhead_estimate,
    }


def run_experiment(
    drop_rates: list[float],
    trials: int,
    output: str | Path = "results/tcp_results.csv",
) -> list[dict[str, float]]:
    rows: list[dict[str, float]] = []
    for drop_rate in drop_rates:
        totals: dict[str, float] = {}
        for trial in range(trials):
            result = run_trial(drop_rate, seed=trial)
            for key, value in result.items():
                totals[key] = totals.get(key, 0.0) + value
        row = {"drop_rate": drop_rate}
        for key, value in totals.items():
            row[key] = value / trials
        rows.append(row)
    write_csv(output, FIELDS, rows)
    return rows


def print_rows(rows: list[dict[str, float]], output: str | Path) -> None:
    for row in rows:
        print(
            f"tcp drop_rate = {row['drop_rate']} "
            f"average_latency_ms={row.get('average_latency_ms', 0.0):.2f} "
            f"p95_latency_ms={row.get('p95_latency_ms', 0.0):.2f} "
            f"delivery_rate={row.get('delivery_rate', 0.0):.4f}"
        )
    print(f"wrote {output}")


def main() -> None:
    args = parse_args()
    rows = run_experiment(args.drop_rates, args.trials, args.output)
    print_rows(rows, args.output)


if __name__ == "__main__":
    main()
