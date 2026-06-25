from __future__ import annotations

import csv
from pathlib import Path


PAYLOADS = [
    b"net-test-ABC",
    b"packet-77",
    b"arqp-random-999",
    b"loss-check-ZZ",
    b"priority-r2-data",
    b"fresh-state-12345",
    b"short",
    b"longer-payload-for-fec-test",
]

PRIORITY_NAMES = [
    "R2_PROTECTED",
    "R1_FRESH",
    "R2_PROTECTED",
    "R1_FRESH",
    "R2_PROTECTED",
    "R1_FRESH",
    "R2_PROTECTED",
    "R1_FRESH",
]

DEFAULT_DROP_RATES = [0.0, 0.05, 0.1, 0.2, 0.3]
UDP_IP_HEADER_BYTES = 28
TCP_IP_HEADER_BYTES = 40


def is_critical_priority(priority_name: str) -> bool:
    return priority_name in {"R2_PROTECTED", "R3_CRITICAL"}


def average_rows(rows: list[dict[str, float]]) -> dict[str, float]:
    totals: dict[str, float] = {}
    for row in rows:
        for key, value in row.items():
            if isinstance(value, (int, float)):
                totals[key] = totals.get(key, 0.0) + float(value)
    return {key: value / len(rows) for key, value in totals.items()} if rows else {}


def write_csv(path: str | Path, fields: list[str], rows: list[dict[str, float]]) -> None:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="") as fp:
        writer = csv.DictWriter(fp, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({field: row.get(field, 0.0) for field in fields})
