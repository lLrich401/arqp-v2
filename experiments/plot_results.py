from __future__ import annotations

import argparse
import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results-dir", default="results")
    return parser.parse_args()


def read_csv(path: Path) -> list[dict[str, float]]:
    if not path.exists():
        raise FileNotFoundError(f"{path} does not exist; run experiments/run_all_experiments.py first")
    with path.open(newline="") as fp:
        rows = []
        for row in csv.DictReader(fp):
            rows.append({key: float(value) if value not in {"", None} else 0.0 for key, value in row.items()})
        return rows


def series(rows: list[dict[str, float]], field: str) -> list[float]:
    return [row.get(field, 0.0) for row in rows]


def save_line_plot(path: Path, title: str, x: list[float], lines: list[tuple[str, list[float]]], ylabel: str) -> None:
    plt.figure(figsize=(7.5, 4.8))
    for label, values in lines:
        plt.plot(x, values, marker="o", linewidth=2, label=label)
    plt.title(title)
    plt.xlabel("drop_rate")
    plt.ylabel(ylabel)
    plt.ylim(bottom=0.0)
    plt.grid(True, alpha=0.3)
    plt.legend()
    plt.tight_layout()
    plt.savefig(path, dpi=160)
    plt.close()


def save_presentation_summary(path: Path, summary_rows: list[dict[str, float]]) -> None:
    if not summary_rows:
        return
    row = summary_rows[-1]
    drop_rate = row.get("drop_rate", 0.0)
    labels = ["ARQP-v2", "UDP", "TCP-like"]
    final_loss = [
        row.get("arqp_final_loss_rate", 0.0),
        row.get("udp_final_loss_rate", 0.0),
        row.get("tcp_final_loss_rate", 0.0),
    ]
    deadline_miss = [
        row.get("arqp_deadline_miss_rate", 0.0),
        row.get("udp_deadline_miss_rate", 0.0),
        row.get("tcp_deadline_miss_rate", 0.0),
    ]

    x = range(len(labels))
    width = 0.34
    plt.figure(figsize=(8.5, 5.2))
    plt.bar([item - width / 2 for item in x], final_loss, width=width, label="final loss")
    plt.bar([item + width / 2 for item in x], deadline_miss, width=width, label="deadline miss")
    plt.xticks(list(x), labels)
    plt.ylim(0.0, 1.0)
    plt.ylabel("rate")
    plt.title(f"Realtime Reliability Tradeoff at {drop_rate:.0%} Drop")
    plt.grid(axis="y", alpha=0.25)
    plt.legend()
    plt.figtext(
        0.5,
        0.01,
        "UDP loses packets, TCP-like delivery is reliable but can be late, "
        "ARQP-v2 selectively recovers important realtime packets.",
        ha="center",
        fontsize=9,
    )
    plt.tight_layout(rect=(0, 0.05, 1, 1))
    plt.savefig(path, dpi=180)
    plt.close()


def main() -> None:
    args = parse_args()
    results_dir = Path(args.results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    arqp_rows = read_csv(results_dir / "arqp_results.csv")
    udp_rows = read_csv(results_dir / "udp_results.csv")
    summary_rows = read_csv(results_dir / "summary.csv")
    x = series(summary_rows, "drop_rate")

    outputs = [
        "final_loss_rate.png",
        "true_final_loss_rate.png",
        "critical_delivery_rate.png",
        "deadline_miss_rate.png",
        "critical_deadline_success_rate.png",
        "recovery_success_rate.png",
        "overhead_ratio.png",
        "presentation_summary.png",
    ]

    save_line_plot(
        results_dir / "final_loss_rate.png",
        "Detected Loss vs Recovery Failure",
        x,
        [
            ("ARQP detected loss", series(arqp_rows, "detected_loss_rate")),
            ("ARQP recovery fail rate", series(arqp_rows, "recovery_fail_rate")),
            ("UDP final loss", series(udp_rows, "final_loss_rate")),
        ],
        "loss rate",
    )
    save_line_plot(
        results_dir / "true_final_loss_rate.png",
        "True Final Loss Rate",
        x,
        [
            ("ARQP-v2", series(summary_rows, "true_final_loss_rate")),
            ("UDP", series(summary_rows, "udp_final_loss_rate")),
        ],
        "true final loss rate",
    )
    save_line_plot(
        results_dir / "critical_delivery_rate.png",
        "Critical Delivery Rate",
        x,
        [
            ("ARQP-v2", series(summary_rows, "arqp_critical_delivery_rate")),
            ("UDP", series(summary_rows, "udp_critical_delivery_rate")),
            ("TCP-like", series(summary_rows, "tcp_critical_delivery_rate")),
        ],
        "delivery rate",
    )
    save_line_plot(
        results_dir / "deadline_miss_rate.png",
        "Deadline Miss Rate",
        x,
        [
            ("ARQP-v2", series(summary_rows, "arqp_deadline_miss_rate")),
            ("UDP", series(summary_rows, "udp_deadline_miss_rate")),
            ("TCP-like", series(summary_rows, "tcp_deadline_miss_rate")),
        ],
        "deadline miss rate",
    )
    save_line_plot(
        results_dir / "critical_deadline_success_rate.png",
        "Critical Deadline Success Rate",
        x,
        [
            ("ARQP-v2", series(summary_rows, "arqp_critical_deadline_success_rate")),
            ("UDP", series(summary_rows, "udp_critical_deadline_success_rate")),
            ("TCP-like", series(summary_rows, "tcp_critical_deadline_success_rate")),
        ],
        "critical deadline success rate",
    )
    save_line_plot(
        results_dir / "recovery_success_rate.png",
        "ARQP Recovery Success Rate",
        x,
        [("ARQP-v2", series(summary_rows, "arqp_recovery_success_rate"))],
        "recovery success rate",
    )
    save_line_plot(
        results_dir / "overhead_ratio.png",
        "Overhead Ratio",
        x,
        [
            ("ARQP-v2", series(summary_rows, "arqp_overhead_ratio")),
            ("UDP", series(summary_rows, "udp_overhead_ratio")),
        ],
        "overhead ratio",
    )
    save_presentation_summary(results_dir / "presentation_summary.png", summary_rows)

    for filename in outputs:
        print(f"wrote {results_dir / filename}")


if __name__ == "__main__":
    main()
