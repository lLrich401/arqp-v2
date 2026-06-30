from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from common import (
    DEFAULT_DROP_RATES,
    LOSS_MODEL_BURST,
    LOSS_MODEL_RANDOM,
    build_payloads,
    build_priority_names,
    write_csv,
)
from run_loss_experiment import run_trial as run_arqp_trial
from udp_baseline import run_trial as run_udp_trial

from arqp import SecurityMode

DEFAULT_R2_RATIOS = [0.25, 0.5, 0.75]

FIELDS = [
    "r2_ratio",
    "drop_rate",
    "arqp_final_loss_rate",
    "udp_final_loss_rate",
    "arqp_critical_delivery_rate",
    "udp_critical_delivery_rate",
    "arqp_overhead_ratio",
    "udp_overhead_ratio",
    "arqp_recovery_success_count",
    "arqp_average_delivery_latency_ms",
    "arqp_p95_delivery_latency_ms",
    "udp_average_delivery_latency_ms",
    "udp_p95_delivery_latency_ms",
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--security", choices=["none", "hmac", "aead"], default="hmac")
    parser.add_argument("--trials", type=int, default=50)
    parser.add_argument("--drop-rates", type=float, nargs="+", default=DEFAULT_DROP_RATES)
    parser.add_argument("--r2-ratios", type=float, nargs="+", default=DEFAULT_R2_RATIOS)
    parser.add_argument("--packet-count", type=int, default=8)
    parser.add_argument("--loss-model", choices=[LOSS_MODEL_RANDOM, LOSS_MODEL_BURST], default=LOSS_MODEL_RANDOM)
    parser.add_argument("--burst-length", type=int, default=3)
    parser.add_argument("--output", default="results/traffic_mix_results.csv")
    return parser.parse_args()


def run_experiment(
    r2_ratios: list[float],
    drop_rates: list[float],
    trials: int,
    security_mode: SecurityMode,
    output: str | Path = "results/traffic_mix_results.csv",
    packet_count: int = 8,
    loss_model: str = LOSS_MODEL_RANDOM,
    burst_length: int = 3,
) -> list[dict[str, float]]:
    payloads = build_payloads(packet_count)
    rows: list[dict[str, float]] = []
    for r2_ratio in r2_ratios:
        priority_names = build_priority_names(r2_ratio, packet_count)
        for drop_rate in drop_rates:
            totals: dict[str, float] = {}
            for trial in range(trials):
                arqp = run_arqp_trial(
                    drop_rate,
                    security_mode,
                    seed=trial,
                    payloads=payloads,
                    priority_names=priority_names,
                    loss_model=loss_model,
                    burst_length=burst_length,
                )
                udp = run_udp_trial(
                    drop_rate,
                    seed=trial,
                    payloads=payloads,
                    priority_names=priority_names,
                    loss_model=loss_model,
                    burst_length=burst_length,
                )
                values = {
                    "arqp_final_loss_rate": arqp["true_final_loss_rate"],
                    "udp_final_loss_rate": udp["true_final_loss_rate"],
                    "arqp_critical_delivery_rate": arqp["critical_delivery_rate"],
                    "udp_critical_delivery_rate": udp["critical_delivery_rate"],
                    "arqp_overhead_ratio": arqp["overhead_ratio"],
                    "udp_overhead_ratio": udp["overhead_ratio"],
                    "arqp_recovery_success_count": arqp["recovery_success_count"],
                    "arqp_average_delivery_latency_ms": arqp["average_delivery_latency_ms"],
                    "arqp_p95_delivery_latency_ms": arqp["p95_delivery_latency_ms"],
                    "udp_average_delivery_latency_ms": udp["average_delivery_latency_ms"],
                    "udp_p95_delivery_latency_ms": udp["p95_delivery_latency_ms"],
                }
                for key, value in values.items():
                    totals[key] = totals.get(key, 0.0) + value

            row = {"r2_ratio": r2_ratio, "drop_rate": drop_rate}
            for key, value in totals.items():
                row[key] = value / trials
            rows.append(row)

    write_csv(output, FIELDS, rows)
    return rows


def main() -> None:
    args = parse_args()
    rows = run_experiment(
        args.r2_ratios,
        args.drop_rates,
        args.trials,
        SecurityMode.parse(args.security),
        args.output,
        packet_count=args.packet_count,
        loss_model=args.loss_model,
        burst_length=args.burst_length,
    )
    for row in rows:
        print(
            f"r2_ratio={row['r2_ratio']:.2f} "
            f"drop_rate={row['drop_rate']:.2f} "
            f"arqp_final_loss_rate={row['arqp_final_loss_rate']:.4f} "
            f"udp_final_loss_rate={row['udp_final_loss_rate']:.4f} "
            f"arqp_overhead_ratio={row['arqp_overhead_ratio']:.4f}"
        )
    print(f"wrote {args.output}")


if __name__ == "__main__":
    main()
