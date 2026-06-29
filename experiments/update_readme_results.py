from __future__ import annotations

import argparse
import csv
from pathlib import Path


RESULTS_START = "<!-- arqp-results:start -->"
RESULTS_END = "<!-- arqp-results:end -->"
RESULTS_START_KO = "<!-- arqp-results-ko:start -->"
RESULTS_END_KO = "<!-- arqp-results-ko:end -->"

MARKERS = {
    "en": (RESULTS_START, RESULTS_END),
    "ko": (RESULTS_START_KO, RESULTS_END_KO),
}

HEADERS = {
    "en": (
        "| drop_rate | ARQP-v2 final loss | UDP final loss | ARQP-v2 critical delivery | "
        "UDP critical delivery | ARQP-v2 overhead ratio |"
    ),
    "ko": (
        "| drop_rate | ARQP-v2 최종 손실 | UDP 최종 손실 | ARQP-v2 중요 데이터 전달률 | "
        "UDP 중요 데이터 전달률 | ARQP-v2 오버헤드 비율 |"
    ),
}


def read_rows(path: str | Path) -> list[dict[str, str]]:
    with Path(path).open(encoding="utf-8", newline="") as fp:
        return list(csv.DictReader(fp))


def _fmt(row: dict[str, str], key: str) -> str:
    return f"{float(row.get(key, 0.0)):.4f}"


def format_results_table(rows: list[dict[str, str]], language: str = "en") -> str:
    start_marker, end_marker = MARKERS[language]
    lines = [
        start_marker,
        HEADERS[language],
        "| --------: | -----------------: | -------------: | ------------------------: | --------------------: | ---------------------: |",
    ]
    for row in rows:
        lines.append(
            "| "
            f"{float(row['drop_rate']):.2f} | "
            f"{_fmt(row, 'arqp_final_loss_rate')} | "
            f"{_fmt(row, 'udp_final_loss_rate')} | "
            f"{_fmt(row, 'arqp_critical_delivery_rate')} | "
            f"{_fmt(row, 'udp_critical_delivery_rate')} | "
            f"{_fmt(row, 'arqp_overhead_ratio')} |"
        )
    lines.append(end_marker)
    return "\n".join(lines)


def replace_marked_block(text: str, replacement: str, language: str = "en") -> str:
    start_marker, end_marker = MARKERS[language]
    start = text.index(start_marker)
    end = text.index(end_marker, start) + len(end_marker)
    return text[:start] + replacement + text[end:]


def update_readme(readme_path: str | Path, summary_path: str | Path, language: str = "en") -> None:
    readme = Path(readme_path)
    replacement = format_results_table(read_rows(summary_path), language=language)
    updated = replace_marked_block(readme.read_text(encoding="utf-8"), replacement, language=language)
    readme.write_text(updated, encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--readme", default="README.md")
    parser.add_argument("--summary", default="results/summary.csv")
    parser.add_argument("--language", choices=sorted(MARKERS), default="en")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    update_readme(args.readme, args.summary, language=args.language)
    print(f"updated {args.readme} from {args.summary}")


if __name__ == "__main__":
    main()
