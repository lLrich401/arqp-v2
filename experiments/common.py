from __future__ import annotations

import csv
import os
import random
from dataclasses import dataclass, field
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

DEFAULT_DROP_RATES = [0.0, 0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8]
DEFAULT_DEADLINE_MS = 100
UDP_IP_HEADER_BYTES = 28
TCP_IP_HEADER_BYTES = 40
LOSS_MODEL_RANDOM = "random"
LOSS_MODEL_BURST = "burst"
PRIORITY_DEADLINES_MS = {
    "R0_DISPOSABLE": 80,
    "R1_FRESH": 150,
    "R2_PROTECTED": 300,
    "R3_CRITICAL": 0,
}

DEADLINE_FIELDS = [
    "deadline_success_count",
    "deadline_miss_count",
    "deadline_success_rate",
    "deadline_miss_rate",
    "critical_deadline_success_count",
    "critical_deadline_miss_count",
    "critical_deadline_success_rate",
    "critical_deadline_miss_rate",
]

RECOVERY_FIELDS = [
    "recovery_attempt_count",
    "recovery_success_count",
    "recovery_fail_count",
    "recovery_success_rate",
    "recovered_critical_packets",
    "recovered_normal_packets",
]


def is_critical_priority(priority_name: str) -> bool:
    return priority_name in {"R2_PROTECTED", "R3_CRITICAL"}


def effective_deadline_ms(priority_name: str, global_deadline_ms: float = DEFAULT_DEADLINE_MS) -> float:
    priority_deadline = PRIORITY_DEADLINES_MS.get(priority_name, 0)
    if priority_deadline > 0:
        return min(float(global_deadline_ms), float(priority_deadline))
    return float(global_deadline_ms)


def deadline_metrics(
    priority_names: list[str],
    delivery_latency_ms_by_index: dict[int, float],
    deadline_ms: float = DEFAULT_DEADLINE_MS,
) -> dict[str, float]:
    success_count = 0
    miss_count = 0
    critical_success_count = 0
    critical_miss_count = 0
    critical_count = 0

    for index, priority_name in enumerate(priority_names):
        is_critical = is_critical_priority(priority_name)
        if is_critical:
            critical_count += 1
        latency_ms = delivery_latency_ms_by_index.get(index)
        if latency_ms is None:
            continue
        arrived_on_time = latency_ms <= effective_deadline_ms(priority_name, deadline_ms)
        if arrived_on_time:
            success_count += 1
            if is_critical:
                critical_success_count += 1
        else:
            miss_count += 1
            if is_critical:
                critical_miss_count += 1

    total_count = len(priority_names)
    return {
        "deadline_success_count": float(success_count),
        "deadline_miss_count": float(miss_count),
        "deadline_success_rate": success_count / total_count if total_count else 1.0,
        "deadline_miss_rate": miss_count / total_count if total_count else 0.0,
        "critical_deadline_success_count": float(critical_success_count),
        "critical_deadline_miss_count": float(critical_miss_count),
        "critical_deadline_success_rate": critical_success_count / critical_count if critical_count else 1.0,
        "critical_deadline_miss_rate": critical_miss_count / critical_count if critical_count else 0.0,
    }


def recovery_success_rate(success_count: float, attempt_count: float) -> float:
    return success_count / attempt_count if attempt_count > 0 else 0.0


def resolve_parallel_jobs(requested_jobs: int, work_items: int) -> int:
    if work_items <= 1:
        return 1
    if requested_jobs > 0:
        return max(1, min(requested_jobs, work_items))
    return max(1, min(os.cpu_count() or 1, work_items))


@dataclass(slots=True)
class DataLossModel:
    drop_rate: float
    seed: int
    mode: str = LOSS_MODEL_RANDOM
    burst_length: int = 3
    rng: random.Random = field(init=False)
    _bad_state: bool = field(init=False, default=False)
    _bad_to_good: float = field(init=False, default=0.0)
    _bad_loss_prob: float = field(init=False, default=0.0)
    _good_loss_prob: float = field(init=False, default=0.0)
    _good_to_bad: float = field(init=False, default=0.0)

    def __post_init__(self) -> None:
        self.rng = random.Random(self.seed)
        self._bad_state = False
        self._bad_to_good = 1.0 / max(1, self.burst_length)
        self._bad_loss_prob = min(1.0, max(0.65, self.drop_rate * 2.5)) if self.drop_rate > 0 else 0.0
        self._good_loss_prob = self.drop_rate * 0.15
        if self._bad_loss_prob <= self._good_loss_prob:
            self._good_to_bad = 0.0
        else:
            bad_share = max(
                0.0,
                min(0.95, (self.drop_rate - self._good_loss_prob) / (self._bad_loss_prob - self._good_loss_prob)),
            )
            self._good_to_bad = self._bad_to_good * bad_share / max(0.05, 1.0 - bad_share)

    def should_drop_data(self) -> bool:
        if self.drop_rate <= 0.0:
            return False
        if self.mode == LOSS_MODEL_RANDOM:
            return self.rng.random() < self.drop_rate
        if self.mode != LOSS_MODEL_BURST:
            raise ValueError(f"unknown loss model: {self.mode}")

        if self._bad_state:
            dropped = self.rng.random() < self._bad_loss_prob
            if self.rng.random() < self._bad_to_good:
                self._bad_state = False
            return dropped

        dropped = self.rng.random() < self._good_loss_prob
        if self.rng.random() < self._good_to_bad:
            self._bad_state = True
        return dropped


def build_loss_model(
    drop_rate: float,
    seed: int,
    loss_model: str = LOSS_MODEL_RANDOM,
    burst_length: int = 3,
) -> DataLossModel:
    return DataLossModel(drop_rate, seed, loss_model, burst_length)


def build_payloads(packet_count: int = len(PAYLOADS)) -> list[bytes]:
    payloads: list[bytes] = []
    for i in range(packet_count):
        base = PAYLOADS[i % len(PAYLOADS)]
        payloads.append(base if i < len(PAYLOADS) else base + f"-{i}".encode())
    return payloads


def build_priority_names(r2_ratio: float = 0.5, packet_count: int = len(PAYLOADS)) -> list[str]:
    if packet_count <= 0:
        return []
    r2_count = max(0, min(packet_count, round(packet_count * r2_ratio)))
    if r2_count == 0:
        return ["R1_FRESH"] * packet_count
    if r2_count == packet_count:
        return ["R2_PROTECTED"] * packet_count

    r2_positions = {
        min(packet_count - 1, round(i * (packet_count - 1) / max(1, r2_count - 1)))
        for i in range(r2_count)
    }
    # Fill any duplicate-rounded slots to keep the requested count stable.
    pos = 0
    while len(r2_positions) < r2_count:
        r2_positions.add(pos)
        pos += 1
    return ["R2_PROTECTED" if i in r2_positions else "R1_FRESH" for i in range(packet_count)]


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
