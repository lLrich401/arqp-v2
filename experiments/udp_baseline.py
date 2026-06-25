from __future__ import annotations

import argparse
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import DEFAULT_DROP_RATES, PAYLOADS, PRIORITY_NAMES, UDP_IP_HEADER_BYTES, is_critical_priority, write_csv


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
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--drop-rates", type=float, nargs="+", default=DEFAULT_DROP_RATES)
    parser.add_argument("--output", default="results/udp_results.csv")
    return parser.parse_args()


def run_trial(drop_rate: float, seed: int) -> dict[str, float]:
    rng = random.Random(seed)
    sent_packets = len(PAYLOADS)
    payload_bytes = sum(len(payload) for payload in PAYLOADS)
    overhead_bytes = sent_packets * UDP_IP_HEADER_BYTES
    received_packets = 0
    critical_sent = 0
    critical_received = 0
    expected_r2_packets = 0
    delivered_r2_packets = 0
    expected_r3_packets = 0
    delivered_r3_packets = 0

    for payload, priority_name in zip(PAYLOADS, PRIORITY_NAMES):
        delivered = rng.random() >= drop_rate
        is_critical = is_critical_priority(priority_name)
        if priority_name == "R2_PROTECTED":
            expected_r2_packets += 1
        if priority_name == "R3_CRITICAL":
            expected_r3_packets += 1
        if is_critical:
            critical_sent += 1
        if delivered:
            received_packets += 1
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
    return {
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
    }


def run_experiment(
    drop_rates: list[float],
    trials: int,
    output: str | Path = "results/udp_results.csv",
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
            f"udp drop_rate = {row['drop_rate']} "
            f"raw_loss_rate={row.get('raw_loss_rate', 0.0):.4f} "
            f"final_loss_rate={row.get('final_loss_rate', 0.0):.4f} "
            f"critical_delivery_rate={row.get('critical_delivery_rate', 0.0):.4f} "
            f"overhead_ratio={row.get('overhead_ratio', 0.0):.4f}"
        )
    print(f"wrote {output}")


def main() -> None:
    args = parse_args()
    rows = run_experiment(args.drop_rates, args.trials, args.output)
    print_rows(rows, args.output)


if __name__ == "__main__":
    main()
