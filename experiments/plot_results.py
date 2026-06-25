from __future__ import annotations

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


RESULTS_DIR = Path("results")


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
    plt.figure(figsize=(7, 4.5))
    for label, values in lines:
        plt.plot(x, values, marker="o", linewidth=2, label=label)
    plt.title(title)
    plt.xlabel("drop_rate")
    plt.ylabel(ylabel)
    plt.grid(True, alpha=0.3)
    plt.legend()
    plt.tight_layout()
    plt.savefig(path, dpi=160)
    plt.close()


def main() -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    arqp_rows = read_csv(RESULTS_DIR / "arqp_results.csv")
    udp_rows = read_csv(RESULTS_DIR / "udp_results.csv")
    summary_rows = read_csv(RESULTS_DIR / "summary.csv")
    x = series(summary_rows, "drop_rate")

    save_line_plot(
        RESULTS_DIR / "final_loss_rate.png",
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
        RESULTS_DIR / "true_final_loss_rate.png",
        "True Final Loss Rate",
        x,
        [
            ("ARQP-v2", series(summary_rows, "true_final_loss_rate")),
            ("UDP", series(udp_rows, "true_final_loss_rate")),
        ],
        "true final loss rate",
    )
    save_line_plot(
        RESULTS_DIR / "critical_delivery_rate.png",
        "Critical Delivery Rate",
        x,
        [
            ("ARQP-v2", series(summary_rows, "arqp_critical_delivery_rate")),
            ("UDP", series(summary_rows, "udp_critical_delivery_rate")),
            ("TCP", series(summary_rows, "tcp_delivery_rate")),
        ],
        "delivery rate",
    )
    save_line_plot(
        RESULTS_DIR / "overhead_ratio.png",
        "Overhead Ratio",
        x,
        [
            ("ARQP-v2", series(summary_rows, "arqp_overhead_ratio")),
            ("UDP", series(summary_rows, "udp_overhead_ratio")),
        ],
        "overhead ratio",
    )
    save_line_plot(
        RESULTS_DIR / "recovery_success.png",
        "ARQP Recovery Success Count",
        x,
        [
            ("ARQP-v2", series(summary_rows, "arqp_recovery_success_count")),
            ("UDP", [0.0 for _ in x]),
        ],
        "recovered packets per trial",
    )

    for filename in [
        "final_loss_rate.png",
        "true_final_loss_rate.png",
        "critical_delivery_rate.png",
        "overhead_ratio.png",
        "recovery_success.png",
    ]:
        print(f"wrote {RESULTS_DIR / filename}")


if __name__ == "__main__":
    main()
