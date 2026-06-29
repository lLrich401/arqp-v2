from __future__ import annotations

import csv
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

DEFAULT_DROP_RATES = [0.0, 0.05, 0.1, 0.2, 0.3]
UDP_IP_HEADER_BYTES = 28
TCP_IP_HEADER_BYTES = 40
LOSS_MODEL_RANDOM = "random"
LOSS_MODEL_BURST = "burst"


def is_critical_priority(priority_name: str) -> bool:
    return priority_name in {"R2_PROTECTED", "R3_CRITICAL"}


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
