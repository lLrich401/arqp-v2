from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from common import (
    DEADLINE_FIELDS,
    DEFAULT_DEADLINE_MS,
    DEFAULT_DROP_RATES,
    LOSS_MODEL_BURST,
    LOSS_MODEL_RANDOM,
    RECOVERY_FIELDS,
    write_csv,
)
from run_loss_experiment import run_experiment as run_arqp_experiment
from tcp_simulated_baseline import run_experiment as run_tcp_experiment
from udp_baseline import run_experiment as run_udp_experiment

from arqp import SecurityMode

SUMMARY_FIELDS = [
    "drop_rate",
    "arqp_final_loss_rate",
    "udp_final_loss_rate",
    "true_final_loss_rate",
    "detected_loss_rate",
    "recovery_fail_rate",
    "arqp_raw_loss_rate",
    "udp_raw_loss_rate",
    "arqp_critical_delivery_rate",
    "udp_critical_delivery_rate",
    "tcp_critical_delivery_rate",
    "tcp_delivery_rate",
    "arqp_overhead_ratio",
    "udp_overhead_ratio",
    "tcp_overhead_estimate",
    *[f"arqp_{field}" for field in RECOVERY_FIELDS],
    "r2_true_final_loss_rate",
    "r3_true_final_loss_rate",
    "arqp_average_delivery_latency_ms",
    "arqp_p95_delivery_latency_ms",
    "udp_average_delivery_latency_ms",
    "udp_p95_delivery_latency_ms",
    "tcp_average_latency_ms",
    "tcp_p95_latency_ms",
    *[f"arqp_{field}" for field in DEADLINE_FIELDS],
    *[f"udp_{field}" for field in DEADLINE_FIELDS],
    *[f"tcp_{field}" for field in DEADLINE_FIELDS],
]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--security", choices=["none", "hmac", "aead"], default="hmac")
    parser.add_argument("--trials", type=int, default=300)
    parser.add_argument("--drop-rates", type=float, nargs="+", default=DEFAULT_DROP_RATES)
    parser.add_argument("--loss-model", choices=[LOSS_MODEL_RANDOM, LOSS_MODEL_BURST], default=LOSS_MODEL_RANDOM)
    parser.add_argument("--burst-length", type=int, default=3)
    parser.add_argument("--deadline-ms", type=float, default=DEFAULT_DEADLINE_MS)
    parser.add_argument("--results-dir", default="results")
    parser.add_argument("--jobs", type=int, default=0, help="parallel drop-rate jobs per experiment; 0 uses CPU/work auto")
    return parser.parse_args()


def by_drop_rate(rows: list[dict[str, float]]) -> dict[float, dict[str, float]]:
    return {float(row["drop_rate"]): row for row in rows}


def build_summary(
    drop_rates: list[float],
    arqp_rows: list[dict[str, float]],
    udp_rows: list[dict[str, float]],
    tcp_rows: list[dict[str, float]],
) -> list[dict[str, float]]:
    arqp = by_drop_rate(arqp_rows)
    udp = by_drop_rate(udp_rows)
    tcp = by_drop_rate(tcp_rows)
    summary: list[dict[str, float]] = []
    for drop_rate in drop_rates:
        arqp_row = arqp[float(drop_rate)]
        udp_row = udp[float(drop_rate)]
        tcp_row = tcp[float(drop_rate)]
        row = {
            "drop_rate": drop_rate,
            "arqp_final_loss_rate": arqp_row.get("true_final_loss_rate", arqp_row.get("final_loss_rate", 0.0)),
            "udp_final_loss_rate": udp_row.get("final_loss_rate", 0.0),
            "true_final_loss_rate": arqp_row.get("true_final_loss_rate", arqp_row.get("final_loss_rate", 0.0)),
            "detected_loss_rate": arqp_row.get("detected_loss_rate", arqp_row.get("raw_loss_rate", 0.0)),
            "recovery_fail_rate": arqp_row.get("recovery_fail_rate", 0.0),
            "arqp_raw_loss_rate": arqp_row.get("raw_loss_rate", 0.0),
            "udp_raw_loss_rate": udp_row.get("raw_loss_rate", 0.0),
            "arqp_critical_delivery_rate": arqp_row.get("critical_delivery_rate", 0.0),
            "udp_critical_delivery_rate": udp_row.get("critical_delivery_rate", 0.0),
            "tcp_critical_delivery_rate": tcp_row.get("critical_delivery_rate", tcp_row.get("delivery_rate", 0.0)),
            "tcp_delivery_rate": tcp_row.get("delivery_rate", 0.0),
            "arqp_overhead_ratio": arqp_row.get("overhead_ratio", 0.0),
            "udp_overhead_ratio": udp_row.get("overhead_ratio", 0.0),
            "tcp_overhead_estimate": tcp_row.get("overhead_estimate", 0.0),
            "r2_true_final_loss_rate": arqp_row.get("r2_true_final_loss_rate", 0.0),
            "r3_true_final_loss_rate": arqp_row.get("r3_true_final_loss_rate", 0.0),
            "arqp_average_delivery_latency_ms": arqp_row.get("average_delivery_latency_ms", 0.0),
            "arqp_p95_delivery_latency_ms": arqp_row.get("p95_delivery_latency_ms", 0.0),
            "udp_average_delivery_latency_ms": udp_row.get("average_delivery_latency_ms", 0.0),
            "udp_p95_delivery_latency_ms": udp_row.get("p95_delivery_latency_ms", 0.0),
            "tcp_average_latency_ms": tcp_row.get("average_latency_ms", 0.0),
            "tcp_p95_latency_ms": tcp_row.get("p95_latency_ms", 0.0),
        }
        for field in RECOVERY_FIELDS:
            row[f"arqp_{field}"] = arqp_row.get(field, 0.0)
        for prefix, source in (("arqp", arqp_row), ("udp", udp_row), ("tcp", tcp_row)):
            for field in DEADLINE_FIELDS:
                row[f"{prefix}_{field}"] = source.get(field, 0.0)
        summary.append(row)
    return summary


def main() -> None:
    args = parse_args()
    results_dir = Path(args.results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    security_mode = SecurityMode.parse(args.security)

    arqp_rows = run_arqp_experiment(
        args.drop_rates,
        args.trials,
        security_mode,
        results_dir / "arqp_results.csv",
        loss_model=args.loss_model,
        burst_length=args.burst_length,
        deadline_ms=args.deadline_ms,
        jobs=args.jobs,
    )
    udp_rows = run_udp_experiment(
        args.drop_rates,
        args.trials,
        results_dir / "udp_results.csv",
        loss_model=args.loss_model,
        burst_length=args.burst_length,
        deadline_ms=args.deadline_ms,
        jobs=args.jobs,
    )
    tcp_rows = run_tcp_experiment(
        args.drop_rates,
        args.trials,
        results_dir / "tcp_results.csv",
        deadline_ms=args.deadline_ms,
        jobs=args.jobs,
    )
    summary_rows = build_summary(args.drop_rates, arqp_rows, udp_rows, tcp_rows)
    write_csv(results_dir / "summary.csv", SUMMARY_FIELDS, summary_rows)

    for row in summary_rows:
        print(
            f"drop_rate = {row['drop_rate']} "
            f"arqp_final_loss_rate={row['arqp_final_loss_rate']:.4f} "
            f"udp_final_loss_rate={row['udp_final_loss_rate']:.4f} "
            f"arqp_critical_delivery_rate={row['arqp_critical_delivery_rate']:.4f} "
            f"udp_critical_delivery_rate={row['udp_critical_delivery_rate']:.4f} "
            f"tcp_deadline_miss_rate={row['tcp_deadline_miss_rate']:.4f} "
            f"arqp_overhead_ratio={row['arqp_overhead_ratio']:.4f}"
        )
    print(f"wrote {results_dir / 'summary.csv'}")


if __name__ == "__main__":
    main()
