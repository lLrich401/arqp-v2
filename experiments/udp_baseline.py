from __future__ import annotations

import argparse
import random
import sys
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import (
    DEADLINE_FIELDS,
    DEFAULT_BASE_DELAY_MS,
    DEFAULT_DEADLINE_MS,
    DEFAULT_DROP_RATES,
    DEFAULT_JITTER_STD_MS,
    LOSS_MODEL_BURST,
    LOSS_MODEL_RANDOM,
    PAYLOADS,
    PRIORITY_NAMES,
    UDP_IP_HEADER_BYTES,
    add_loss_model_arguments,
    add_workload_arguments,
    build_bidirectional_loss_model,
    build_payloads,
    build_priority_mix,
    deadline_metrics,
    is_critical_priority,
    percentile,
    priority_ratios_from_args,
    resolve_parallel_jobs,
    simulated_latency_ms,
    write_csv,
)

FIELDS = [
    "drop_rate",
    "sent_packets",
    "received_packets",
    "true_final_loss_rate",
    "raw_loss_rate",
    "final_loss_rate",
    "critical_delivery_rate",
    "expected_r3_packets",
    "delivered_r3_packets",
    "r3_delivery_rate",
    "r3_true_final_loss_rate",
    "expected_r2_packets",
    "delivered_r2_packets",
    "r2_delivery_rate",
    "r2_true_final_loss_rate",
    "payload_bytes",
    "overhead_bytes",
    "overhead_ratio",
    *DEADLINE_FIELDS,
    "average_delivery_latency_ms",
    "p95_delivery_latency_ms",
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--drop-rates", type=float, nargs="+", default=DEFAULT_DROP_RATES)
    parser.add_argument("--loss-model", choices=[LOSS_MODEL_RANDOM, LOSS_MODEL_BURST], default=LOSS_MODEL_RANDOM)
    parser.add_argument("--burst-length", type=int, default=3)
    parser.add_argument("--deadline-ms", type=float, default=DEFAULT_DEADLINE_MS)
    parser.add_argument("--base-delay-ms", type=float, default=DEFAULT_BASE_DELAY_MS)
    parser.add_argument("--jitter-std-ms", type=float, default=DEFAULT_JITTER_STD_MS)
    parser.add_argument("--output", default="results/udp_results.csv")
    parser.add_argument("--jobs", type=int, default=0, help="parallel drop-rate jobs; 0 uses CPU/work auto")
    add_loss_model_arguments(parser)
    add_workload_arguments(parser)
    return parser.parse_args()


def run_trial(
    drop_rate: float,
    seed: int,
    payloads: list[bytes] | None = None,
    priority_names: list[str] | None = None,
    loss_model: str = LOSS_MODEL_RANDOM,
    burst_length: int = 3,
    deadline_ms: float = DEFAULT_DEADLINE_MS,
    forward_loss_rate: float | None = None,
    reverse_loss_rate: float = 0.0,
    loss_all_types: bool = False,
    base_delay_ms: float = DEFAULT_BASE_DELAY_MS,
    jitter_std_ms: float = DEFAULT_JITTER_STD_MS,
) -> dict[str, float]:
    payloads = payloads if payloads is not None else PAYLOADS
    priority_names = priority_names if priority_names is not None else PRIORITY_NAMES
    forward_rate = drop_rate if forward_loss_rate is None else forward_loss_rate
    loss = build_bidirectional_loss_model(
        forward_rate,
        seed,
        reverse_loss_rate=reverse_loss_rate,
        loss_model=loss_model,
        burst_length=burst_length,
        loss_all_types=loss_all_types,
    )
    latency_rng = random.Random((seed + 1) * 7919)
    sent_packets = len(payloads)
    payload_bytes = sum(len(payload) for payload in payloads)
    overhead_bytes = sent_packets * UDP_IP_HEADER_BYTES
    received_packets = 0
    critical_sent = 0
    critical_received = 0
    expected_r2_packets = 0
    delivered_r2_packets = 0
    expected_r3_packets = 0
    delivered_r3_packets = 0

    delivery_latencies: list[float] = []
    delivery_latency_ms_by_index: dict[int, float] = {}
    for i, (_payload, priority_name) in enumerate(zip(payloads, priority_names, strict=True)):
        delivered = not loss.should_drop_forward()
        is_critical = is_critical_priority(priority_name)
        if priority_name == "R2_PROTECTED":
            expected_r2_packets += 1
        if priority_name == "R3_CRITICAL":
            expected_r3_packets += 1
        if is_critical:
            critical_sent += 1
        if delivered:
            received_packets += 1
            latency_ms = simulated_latency_ms(latency_rng, base_delay_ms, jitter_std_ms)
            delivery_latencies.append(latency_ms)
            delivery_latency_ms_by_index[i] = latency_ms
            if is_critical:
                critical_received += 1
            if priority_name == "R2_PROTECTED":
                delivered_r2_packets += 1
            if priority_name == "R3_CRITICAL":
                delivered_r3_packets += 1

    lost_packets = sent_packets - received_packets
    r2_delivery_rate = delivered_r2_packets / expected_r2_packets if expected_r2_packets else 1.0
    r3_delivery_rate = delivered_r3_packets / expected_r3_packets if expected_r3_packets else 1.0
    total_bytes = payload_bytes + overhead_bytes
    result = {
        "sent_packets": sent_packets,
        "received_packets": received_packets,
        "true_final_loss_rate": lost_packets / sent_packets if sent_packets else 0.0,
        "raw_loss_rate": lost_packets / sent_packets if sent_packets else 0.0,
        "final_loss_rate": lost_packets / sent_packets if sent_packets else 0.0,
        "critical_delivery_rate": critical_received / critical_sent if critical_sent else 1.0,
        "expected_r3_packets": expected_r3_packets,
        "delivered_r3_packets": delivered_r3_packets,
        "r3_delivery_rate": r3_delivery_rate,
        "r3_true_final_loss_rate": 1 - r3_delivery_rate,
        "expected_r2_packets": expected_r2_packets,
        "delivered_r2_packets": delivered_r2_packets,
        "r2_delivery_rate": r2_delivery_rate,
        "r2_true_final_loss_rate": 1 - r2_delivery_rate,
        "payload_bytes": payload_bytes,
        "overhead_bytes": overhead_bytes,
        "overhead_ratio": overhead_bytes / total_bytes if total_bytes else 0.0,
        "average_delivery_latency_ms": sum(delivery_latencies) / len(delivery_latencies) if delivery_latencies else 0.0,
        "p95_delivery_latency_ms": percentile(delivery_latencies, 0.95),
    }
    result.update(deadline_metrics(priority_names, delivery_latency_ms_by_index, deadline_ms))
    return result


@dataclass(frozen=True, slots=True)
class DropRateJob:
    drop_rate: float
    trials: int
    payloads: list[bytes] | None
    priority_names: list[str] | None
    loss_model: str
    burst_length: int
    deadline_ms: float
    forward_loss_rate: float | None = None
    reverse_loss_rate: float = 0.0
    loss_all_types: bool = False
    base_delay_ms: float = DEFAULT_BASE_DELAY_MS
    jitter_std_ms: float = DEFAULT_JITTER_STD_MS
    seed: int = 0


def run_drop_rate_job(job: DropRateJob) -> dict[str, float]:
    totals: dict[str, float] = {}
    for trial in range(job.trials):
        result = run_trial(
            job.drop_rate,
            seed=job.seed + trial,
            payloads=job.payloads,
            priority_names=job.priority_names,
            loss_model=job.loss_model,
            burst_length=job.burst_length,
            deadline_ms=job.deadline_ms,
            forward_loss_rate=job.forward_loss_rate,
            reverse_loss_rate=job.reverse_loss_rate,
            loss_all_types=job.loss_all_types,
            base_delay_ms=job.base_delay_ms,
            jitter_std_ms=job.jitter_std_ms,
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
    output: str | Path = "results/udp_results.csv",
    payloads: list[bytes] | None = None,
    priority_names: list[str] | None = None,
    loss_model: str = LOSS_MODEL_RANDOM,
    burst_length: int = 3,
    deadline_ms: float = DEFAULT_DEADLINE_MS,
    jobs: int = 1,
    forward_loss_rate: float | None = None,
    reverse_loss_rate: float = 0.0,
    loss_all_types: bool = False,
    base_delay_ms: float = DEFAULT_BASE_DELAY_MS,
    jitter_std_ms: float = DEFAULT_JITTER_STD_MS,
    seed: int = 0,
) -> list[dict[str, float]]:
    work = [
        DropRateJob(
            drop_rate=drop_rate,
            trials=trials,
            payloads=payloads,
            priority_names=priority_names,
            loss_model=loss_model,
            burst_length=burst_length,
            deadline_ms=deadline_ms,
            forward_loss_rate=forward_loss_rate,
            reverse_loss_rate=reverse_loss_rate,
            loss_all_types=loss_all_types,
            base_delay_ms=base_delay_ms,
            jitter_std_ms=jitter_std_ms,
            seed=seed,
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
            f"udp drop_rate = {row['drop_rate']} "
            f"raw_loss_rate={row.get('raw_loss_rate', 0.0):.4f} "
            f"final_loss_rate={row.get('final_loss_rate', 0.0):.4f} "
            f"critical_delivery_rate={row.get('critical_delivery_rate', 0.0):.4f} "
            f"overhead_ratio={row.get('overhead_ratio', 0.0):.4f}"
        )
    print(f"wrote {output}")


def main() -> None:
    args = parse_args()
    ratios = priority_ratios_from_args(args)
    payloads = build_payloads(args.packet_count) if args.packet_count != len(PAYLOADS) else None
    priority_names = (
        build_priority_mix(args.packet_count, ratios, seed=args.seed)
        if ratios is not None or args.packet_count != len(PAYLOADS)
        else None
    )
    rows = run_experiment(
        args.drop_rates,
        args.trials,
        args.output,
        payloads=payloads,
        priority_names=priority_names,
        loss_model=args.loss_model,
        burst_length=args.burst_length,
        deadline_ms=args.deadline_ms,
        jobs=args.jobs,
        forward_loss_rate=args.forward_loss_rate,
        reverse_loss_rate=args.reverse_loss_rate,
        loss_all_types=args.loss_all_types,
        base_delay_ms=args.base_delay_ms,
        jitter_std_ms=args.jitter_std_ms,
        seed=args.seed,
    )
    print_rows(rows, args.output)


if __name__ == "__main__":
    main()
