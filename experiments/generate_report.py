"""Generate a paper-style ARQP-v2 performance report from experiment outputs."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any


def read_summary(path: Path) -> list[dict[str, float]]:
    if not path.exists():
        raise FileNotFoundError(f"{path} does not exist; run experiments/run_all_experiments.py first")
    with path.open(newline="", encoding="utf-8") as fp:
        return [
            {key: float(value) if value not in {"", None} else 0.0 for key, value in row.items()}
            for row in csv.DictReader(fp)
        ]


def read_json(path: Path) -> Any:
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def read_mixed_csv(path: Path) -> list[dict[str, Any]]:
    with path.open(newline="", encoding="utf-8") as fp:
        rows: list[dict[str, Any]] = []
        for row in csv.DictReader(fp):
            converted: dict[str, Any] = {}
            for key, value in row.items():
                try:
                    converted[key] = float(value) if value not in {"", None} else 0.0
                except ValueError:
                    converted[key] = value
            rows.append(converted)
        return rows


def nearest_row(rows: list[dict[str, float]], drop_rate: float) -> dict[str, float]:
    if not rows:
        return {}
    return min(rows, key=lambda row: abs(row.get("drop_rate", 0.0) - drop_rate))


def rate(value: float) -> str:
    return f"{value * 100:.2f}%"


def number(value: float) -> str:
    return f"{value:.4f}"


def benchmark_table(benchmarks: Any) -> str:
    if not isinstance(benchmarks, list):
        return "No benchmark JSON was provided.\n"
    lines = [
        "| Benchmark | Messages | Payload bytes | msg/s | p95 latency ms | Peak memory bytes |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for item in benchmarks:
        if not isinstance(item, dict):
            continue
        lines.append(
            "| {name} | {messages} | {payload_bytes} | {messages_per_second} | {latency_ms_p95} | {peak_memory_bytes} |".format(
                name=item.get("name", "unknown"),
                messages=item.get("messages", 0),
                payload_bytes=item.get("payload_bytes", 0),
                messages_per_second=item.get("messages_per_second", 0),
                latency_ms_p95=item.get("latency_ms_p95", 0),
                peak_memory_bytes=item.get("peak_memory_bytes", 0),
            )
        )
    return "\n".join(lines) + "\n"


def wan_section(wan_rows: list[dict[str, Any]] | None) -> str:
    if not wan_rows:
        return "No WAN/netem CSV was provided. Use `experiments/long_run_netem.py` for physical-link evidence.\n"
    row = wan_rows[0]
    return (
        "| Profile | Sent | Echoes | Delivery | Deadline miss | Avg latency ms | p95 latency ms |\n"
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |\n"
        f"| {row.get('profile', 'unknown')} | {row.get('sent_packets', 0.0):.0f} | "
        f"{row.get('received_echoes', 0.0):.0f} | {rate(row.get('delivery_rate', 0.0))} | "
        f"{rate(row.get('deadline_miss_rate', 0.0))} | {row.get('average_latency_ms', 0.0):.2f} | "
        f"{row.get('p95_latency_ms', 0.0):.2f} |\n"
    )


def build_report(
    summary_rows: list[dict[str, float]],
    benchmarks: Any = None,
    wan_rows: list[dict[str, Any]] | None = None,
) -> str:
    reference = nearest_row(summary_rows, 0.30)
    worst = summary_rows[-1] if summary_rows else {}
    arqp_loss = reference.get("true_final_loss_rate", 0.0)
    udp_loss = reference.get("udp_final_loss_rate", 0.0)
    tcp_deadline_miss = reference.get("tcp_deadline_miss_rate", 0.0)
    arqp_deadline_miss = reference.get("arqp_deadline_miss_rate", 0.0)
    critical_gap = reference.get("arqp_critical_delivery_rate", 0.0) - reference.get("udp_critical_delivery_rate", 0.0)
    loss_reduction = (udp_loss - arqp_loss) / udp_loss if udp_loss > 0 else 0.0

    return f"""# ARQP-v2 Performance Report

## Abstract

ARQP-v2 is a priority-aware realtime UDP transport prototype. The evaluation compares ARQP-v2 against plain UDP and a TCP-like reliability baseline under controlled packet loss. The main result at {rate(reference.get("drop_rate", 0.0))} simulated loss is that ARQP-v2 lowers final loss from {rate(udp_loss)} to {rate(arqp_loss)} while keeping protected/critical delivery {rate(critical_gap)} higher than UDP.

## Methodology

- Protocols: ARQP-v2, UDP baseline, TCP-like retransmission-latency baseline.
- Workload: alternating `R2_PROTECTED` and `R1_FRESH` realtime packets.
- Deadline model: global 100 ms evaluation deadline unless a priority is stricter.
- Main command: `python experiments/run_all_experiments.py --security aead --trials 300 --deadline-ms 100 --drop-rates 0.0 0.05 0.1 0.2 0.3 0.4 0.5 0.6 0.7 0.8 --results-dir results`.
- Graph command: `python experiments/plot_results.py --results-dir results`.

## Key Results

| Drop | ARQP final loss | UDP final loss | Loss reduction | ARQP critical delivery | UDP critical delivery | TCP deadline miss | ARQP deadline miss | ARQP overhead |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| {rate(reference.get("drop_rate", 0.0))} | {rate(arqp_loss)} | {rate(udp_loss)} | {rate(loss_reduction)} | {rate(reference.get("arqp_critical_delivery_rate", 0.0))} | {rate(reference.get("udp_critical_delivery_rate", 0.0))} | {rate(tcp_deadline_miss)} | {rate(arqp_deadline_miss)} | {number(reference.get("arqp_overhead_ratio", 0.0))} |

At the highest configured drop rate ({rate(worst.get("drop_rate", 0.0))}), ARQP-v2 still reports critical delivery of {rate(worst.get("arqp_critical_delivery_rate", 0.0))}, while UDP critical delivery is {rate(worst.get("udp_critical_delivery_rate", 0.0))}. This highlights the intended tradeoff: ARQP spends overhead selectively to preserve important realtime packets.

## TCP-like Baseline Interpretation

The TCP-like baseline keeps delivery high by modeling retransmission, but retransmission increases latency. This is why the report includes deadline miss rate alongside delivery rate. A packet that arrives after its realtime deadline is counted as a realtime failure even when it eventually arrives.

## Local Microbenchmark Evidence

{benchmark_table(benchmarks)}

## WAN/netem Evidence

{wan_section(wan_rows)}

## Threats To Validity

- The deterministic CSV experiments are simulations, not packet captures from kernel TCP or production WAN traffic.
- The TCP-like baseline models retransmission latency and reliability, but it is not a full TCP congestion-control implementation.
- The WAN/netem harness depends on host kernel, NIC, VM, and `tc` behavior; record manifest files with every run.
- ARQP-v2 uses a pre-shared key model and is not production-ready.

## Reproducibility Checklist

- Commit the exact source revision.
- Save `results/summary.csv`, all PNG graphs, and `results/benchmark.json`.
- For netem/WAN runs, save `results/wan/wan_manifest.json` and `results/wan/wan_results.csv`.
- Re-run `python -m ruff check .`, `python -m mypy`, `python -m pytest`, `python -m compileall -q src tests examples experiments`, and `python -m build`.
"""


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate a Markdown performance report.")
    parser.add_argument("--summary", default="results/summary.csv")
    parser.add_argument("--benchmark", default="results/benchmark.json")
    parser.add_argument("--wan", default="results/wan/wan_results.csv")
    parser.add_argument("--output", default="docs/performance_report.md")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    summary_rows = read_summary(Path(args.summary))
    benchmarks = read_json(Path(args.benchmark))
    wan_path = Path(args.wan)
    wan_rows = read_mixed_csv(wan_path) if wan_path.exists() else None
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(build_report(summary_rows, benchmarks, wan_rows), encoding="utf-8")
    print(f"wrote {output}")


if __name__ == "__main__":
    main()
