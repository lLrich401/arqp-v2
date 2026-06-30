from __future__ import annotations

import argparse
import random
import statistics
import sys
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import (
    DEADLINE_FIELDS,
    DEFAULT_DEADLINE_MS,
    DEFAULT_DROP_RATES,
    PAYLOADS,
    PRIORITY_NAMES,
    TCP_IP_HEADER_BYTES,
    deadline_metrics,
    is_critical_priority,
    resolve_parallel_jobs,
    write_csv,
)

FIELDS = [
    "drop_rate",
    "average_latency_ms",
    "p95_latency_ms",
    "received_packets",
    "delivery_rate",
    "critical_delivery_rate",
    "true_final_loss_rate",
    "final_loss_rate",
    "retransmission_events",
    "payload_bytes",
    "overhead_estimate",
    *DEADLINE_FIELDS,
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--drop-rates", type=float, nargs="+", default=DEFAULT_DROP_RATES)
    parser.add_argument("--deadline-ms", type=float, default=DEFAULT_DEADLINE_MS)
    parser.add_argument("--output", default="results/tcp_results.csv")
    parser.add_argument("--jobs", type=int, default=0, help="parallel drop-rate jobs; 0 uses CPU/work auto")
    return parser.parse_args()


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round((len(ordered) - 1) * p)))
    return ordered[index]


def run_trial(
    drop_rate: float,
    seed: int,
    payloads: list[bytes] | None = None,
    priority_names: list[str] | None = None,
    deadline_ms: float = DEFAULT_DEADLINE_MS,
) -> dict[str, float]:
    rng = random.Random(seed)
    payloads = payloads if payloads is not None else PAYLOADS
    priority_names = priority_names if priority_names is not None else PRIORITY_NAMES
    latencies: list[float] = []
    latency_by_index: dict[int, float] = {}
    payload_bytes = sum(len(payload) for payload in payloads)
    retransmission_events = 0

    for index, _payload in enumerate(payloads):
        latency_ms = 10.0 + rng.uniform(0.0, 2.0)
        if rng.random() < drop_rate:
            retransmission_events += 1
            latency_ms += 95.0 + rng.uniform(0.0, 35.0) + drop_rate * 60.0
            if rng.random() < drop_rate * 0.35:
                retransmission_events += 1
                latency_ms += 90.0 + rng.uniform(0.0, 40.0)
        latencies.append(latency_ms)
        latency_by_index[index] = latency_ms

    received_packets = len(payloads)
    critical_sent = sum(1 for priority_name in priority_names if is_critical_priority(priority_name))
    overhead_estimate = (len(payloads) + retransmission_events) * TCP_IP_HEADER_BYTES
    result = {
        "average_latency_ms": statistics.fmean(latencies) if latencies else 0.0,
        "p95_latency_ms": percentile(latencies, 0.95),
        "received_packets": received_packets,
        "delivery_rate": 1.0,
        "critical_delivery_rate": 1.0 if critical_sent else 1.0,
        "true_final_loss_rate": 0.0,
        "final_loss_rate": 0.0,
        "retransmission_events": retransmission_events,
        "payload_bytes": payload_bytes,
        "overhead_estimate": overhead_estimate,
    }
    result.update(deadline_metrics(priority_names, latency_by_index, deadline_ms))
    return result


@dataclass(frozen=True, slots=True)
class DropRateJob:
    drop_rate: float
    trials: int
    payloads: list[bytes] | None
    priority_names: list[str] | None
    deadline_ms: float


def run_drop_rate_job(job: DropRateJob) -> dict[str, float]:
    totals: dict[str, float] = {}
    for trial in range(job.trials):
        result = run_trial(
            job.drop_rate,
            seed=trial,
            payloads=job.payloads,
            priority_names=job.priority_names,
            deadline_ms=job.deadline_ms,
        )
        for key, value in result.items():
            totals[key] = totals.get(key, 0.0) + value
    row = {"drop_rate": job.drop_rate}
    for key, value in totals.items():
        row[key] = value / job.trials
    return row


def run_experiment(
    drop_rates: list[float],
    trials: int,
    output: str | Path = "results/tcp_results.csv",
    payloads: list[bytes] | None = None,
    priority_names: list[str] | None = None,
    deadline_ms: float = DEFAULT_DEADLINE_MS,
    jobs: int = 1,
) -> list[dict[str, float]]:
    work = [
        DropRateJob(
            drop_rate=drop_rate,
            trials=trials,
            payloads=payloads,
            priority_names=priority_names,
            deadline_ms=deadline_ms,
        )
        for drop_rate in drop_rates
    ]
    parallel_jobs = resolve_parallel_jobs(jobs, len(work))
    if parallel_jobs == 1:
        rows = [run_drop_rate_job(job) for job in work]
    else:
        try:
            with ProcessPoolExecutor(max_workers=parallel_jobs) as executor:
                rows = list(executor.map(run_drop_rate_job, work))
        except OSError:
            rows = [run_drop_rate_job(job) for job in work]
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
    rows = run_experiment(args.drop_rates, args.trials, args.output, deadline_ms=args.deadline_ms, jobs=args.jobs)
    print_rows(rows, args.output)


if __name__ == "__main__":
    main()
