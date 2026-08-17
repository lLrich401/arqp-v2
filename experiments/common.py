from __future__ import annotations

import argparse
import csv
import json
import math
import os
import random
import statistics
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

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
LOSS_SCOPE_DATA_ONLY = "data-only"
LOSS_SCOPE_ALL_TYPES = "all-types"
REVERSE_SEED_OFFSET = 0x9E3779B9
DATA_PACKET_TYPE = "DATA"
CONTROL_PACKET_TYPES = ("ACK", "NACK", "FEC", "HELLO", "CLOSE", "METRIC")
DEFAULT_BASE_DELAY_MS = 10.0
DEFAULT_JITTER_STD_MS = 2.0
PRIORITY_ORDER = ("R0_DISPOSABLE", "R1_FRESH", "R2_PROTECTED", "R3_CRITICAL")
DEFAULT_PRIORITY_RATIOS = {
    "R0_DISPOSABLE": 0.0,
    "R1_FRESH": 0.5,
    "R2_PROTECTED": 0.5,
    "R3_CRITICAL": 0.0,
}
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
    "on_time_delivery_rate",
    "late_delivery_rate",
    "loss_rate",
    "realtime_success_rate",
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
    """Compute deadline and realtime-usefulness metrics.

    ``deadline_success_rate``/``deadline_miss_rate`` keep their historical
    meaning: on-time and late deliveries divided by *all expected* packets.
    ``on_time_delivery_rate``, ``late_delivery_rate`` and ``loss_rate`` form a
    partition of the expected packets, and ``realtime_success_rate`` is the
    fraction of expected packets that arrived before their deadline.
    """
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
    delivered_count = success_count + miss_count
    lost_count = max(0, total_count - delivered_count)
    return {
        "deadline_success_count": float(success_count),
        "deadline_miss_count": float(miss_count),
        "deadline_success_rate": success_count / total_count if total_count else 1.0,
        "deadline_miss_rate": miss_count / total_count if total_count else 0.0,
        "critical_deadline_success_count": float(critical_success_count),
        "critical_deadline_miss_count": float(critical_miss_count),
        "critical_deadline_success_rate": critical_success_count / critical_count if critical_count else 1.0,
        "critical_deadline_miss_rate": critical_miss_count / critical_count if critical_count else 0.0,
        "on_time_delivery_rate": success_count / total_count if total_count else 1.0,
        "late_delivery_rate": miss_count / total_count if total_count else 0.0,
        "loss_rate": lost_count / total_count if total_count else 0.0,
        "realtime_success_rate": success_count / total_count if total_count else 1.0,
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
    scope: str = LOSS_SCOPE_DATA_ONLY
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
        return self.should_drop(DATA_PACKET_TYPE)

    def should_drop(self, packet_type: str = DATA_PACKET_TYPE) -> bool:
        """Draw a loss decision for one packet.

        The legacy ``data-only`` scope keeps the historical behaviour where
        only DATA packets can be lost. The ``all-types`` scope applies the same
        loss process to every packet type, including ACK/NACK/FEC/HELLO.
        """
        if not self.applies_to(packet_type):
            return False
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

    def applies_to(self, packet_type: str) -> bool:
        if self.scope == LOSS_SCOPE_ALL_TYPES:
            return packet_type == DATA_PACKET_TYPE or packet_type in CONTROL_PACKET_TYPES
        return packet_type == DATA_PACKET_TYPE


@dataclass(slots=True)
class BidirectionalLossModel:
    """Independent forward and reverse loss processes with separate seeds."""

    forward: DataLossModel
    reverse: DataLossModel

    @property
    def mode(self) -> str:
        return self.forward.mode

    @property
    def scope(self) -> str:
        return self.forward.scope

    @property
    def loss_all_types(self) -> bool:
        return self.forward.scope == LOSS_SCOPE_ALL_TYPES

    def should_drop_forward(self, packet_type: str = DATA_PACKET_TYPE) -> bool:
        return self.forward.should_drop(packet_type)

    def should_drop_reverse(self, packet_type: str = DATA_PACKET_TYPE) -> bool:
        return self.reverse.should_drop(packet_type)

    def should_drop_data(self) -> bool:
        return self.should_drop_forward(DATA_PACKET_TYPE)


def build_loss_model(
    drop_rate: float,
    seed: int,
    loss_model: str = LOSS_MODEL_RANDOM,
    burst_length: int = 3,
    scope: str = LOSS_SCOPE_DATA_ONLY,
) -> DataLossModel:
    return DataLossModel(drop_rate, seed, loss_model, burst_length, scope)


def build_bidirectional_loss_model(
    forward_loss_rate: float,
    seed: int,
    reverse_loss_rate: float = 0.0,
    loss_model: str = LOSS_MODEL_RANDOM,
    burst_length: int = 3,
    loss_all_types: bool = False,
) -> BidirectionalLossModel:
    """Build forward/reverse loss processes driven by independent seeds."""
    scope = LOSS_SCOPE_ALL_TYPES if loss_all_types else LOSS_SCOPE_DATA_ONLY
    forward = DataLossModel(forward_loss_rate, seed, loss_model, burst_length, scope)
    reverse = DataLossModel(
        reverse_loss_rate,
        (seed + REVERSE_SEED_OFFSET) % (2**32),
        loss_model,
        burst_length,
        scope,
    )
    return BidirectionalLossModel(forward, reverse)


def build_payloads(packet_count: int = len(PAYLOADS)) -> list[bytes]:
    payloads: list[bytes] = []
    for i in range(packet_count):
        base = PAYLOADS[i % len(PAYLOADS)]
        payloads.append(base if i < len(PAYLOADS) else base + f"-{i}".encode())
    return payloads


def normalize_priority_ratios(ratios: dict[str, float]) -> dict[str, float]:
    """Validate and normalize a priority ratio mix so it sums to 1.0."""
    cleaned: dict[str, float] = {}
    for name in PRIORITY_ORDER:
        value = float(ratios.get(name, 0.0))
        if value < 0.0:
            raise ValueError(f"priority ratio for {name} must be >= 0")
        cleaned[name] = value
    total = sum(cleaned.values())
    if total <= 0.0:
        raise ValueError("at least one priority ratio must be greater than zero")
    return {name: value / total for name, value in cleaned.items()}


def build_priority_mix(
    packet_count: int,
    ratios: dict[str, float] | None = None,
    seed: int = 0,
) -> list[str]:
    """Generate a reproducible four-priority traffic mix.

    The composition is exact (largest-remainder allocation) and the ordering is
    a deterministic shuffle of that composition, so the same ``seed`` always
    produces the same sequence.
    """
    if packet_count <= 0:
        return []
    normalized = normalize_priority_ratios(ratios if ratios is not None else DEFAULT_PRIORITY_RATIOS)
    raw_counts = {name: normalized[name] * packet_count for name in PRIORITY_ORDER}
    counts = {name: int(math.floor(value)) for name, value in raw_counts.items()}
    remainder = packet_count - sum(counts.values())
    if remainder > 0:
        ordered = sorted(
            PRIORITY_ORDER,
            key=lambda name: (-(raw_counts[name] - counts[name]), PRIORITY_ORDER.index(name)),
        )
        for name in ordered[:remainder]:
            counts[name] += 1

    mix: list[str] = []
    for name in PRIORITY_ORDER:
        mix.extend([name] * counts[name])
    random.Random(seed).shuffle(mix)
    return mix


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


def simulated_latency_ms(
    rng: random.Random,
    base_delay_ms: float = DEFAULT_BASE_DELAY_MS,
    jitter_std_ms: float = DEFAULT_JITTER_STD_MS,
) -> float:
    """Draw a strictly non-negative one-way latency sample.

    The jitter term uses ``abs(gauss(0, jitter_std))`` and the result is clamped
    at zero, so a latency sample can never be negative and never depends on the
    packet index.
    """
    base = max(0.0, float(base_delay_ms))
    jitter = abs(rng.gauss(0.0, max(0.0, float(jitter_std_ms))))
    return max(0.0, base + jitter)


def percentile(values: list[float], percentile_value: float) -> float:
    """Nearest-rank percentile where ``percentile_value`` is a 0..1 fraction."""
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * percentile_value))))
    return ordered[index]


def summarize_samples(values: list[float], confidence_z: float = 1.96) -> dict[str, float]:
    """Return mean/median/std/percentiles and a 95% confidence interval."""
    if not values:
        return {
            "count": 0.0,
            "mean": 0.0,
            "median": 0.0,
            "std": 0.0,
            "p50": 0.0,
            "p95": 0.0,
            "p99": 0.0,
            "ci95_low": 0.0,
            "ci95_high": 0.0,
            "ci95_half_width": 0.0,
        }
    count = len(values)
    mean = statistics.fmean(values)
    std = statistics.stdev(values) if count > 1 else 0.0
    half_width = confidence_z * std / math.sqrt(count) if count > 1 else 0.0
    return {
        "count": float(count),
        "mean": mean,
        "median": statistics.median(values),
        "std": std,
        "p50": percentile(values, 0.50),
        "p95": percentile(values, 0.95),
        "p99": percentile(values, 0.99),
        "ci95_low": mean - half_width,
        "ci95_high": mean + half_width,
        "ci95_half_width": half_width,
    }


def summarize_trials(rows: list[dict[str, float]], keys: list[str] | None = None) -> dict[str, float]:
    """Aggregate per-trial rows into mean/median/std/percentile/CI columns."""
    if not rows:
        return {}
    metric_keys = keys if keys is not None else sorted({key for row in rows for key in row})
    summary: dict[str, float] = {}
    for key in metric_keys:
        values = [float(row[key]) for row in rows if isinstance(row.get(key), (int, float))]
        if not values:
            continue
        stats = summarize_samples(values)
        summary[key] = stats["mean"]
        for stat_name, stat_value in stats.items():
            summary[f"{key}_{stat_name}"] = stat_value
    return summary


def git_commit_sha(default: str = "unknown") -> str:
    """Return the current git commit SHA, or *default* when unavailable."""
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return default
    sha = result.stdout.strip()
    return sha if result.returncode == 0 and sha else default


EXPERIMENT_METADATA_FIELDS = [
    "git_commit_sha",
    "trials",
    "seed",
    "seeds",
    "packet_count",
    "loss_model",
    "loss_scope",
    "drop_rate",
    "forward_loss_rate",
    "reverse_loss_rate",
    "base_delay_ms",
    "jitter_std_ms",
    "fec_profile",
    "security_mode",
    "loss_estimator",
    "deadline_ms",
]


def experiment_metadata(**values: Any) -> dict[str, Any]:
    """Build a reproducibility manifest row for CSV/JSON experiment output."""
    metadata: dict[str, Any] = {field_name: "" for field_name in EXPERIMENT_METADATA_FIELDS}
    metadata["git_commit_sha"] = git_commit_sha()
    for key, value in values.items():
        if isinstance(value, (list, tuple)):
            metadata[key] = ",".join(str(item) for item in value)
        elif value is not None:
            metadata[key] = value
    return metadata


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


def write_manifest(path: str | Path, manifest: dict[str, Any]) -> None:
    """Write a reproducibility manifest (metadata + run arguments) as JSON."""
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(manifest, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")


def add_loss_model_arguments(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    """Register the shared bidirectional loss-model CLI options."""
    parser.add_argument(
        "--forward-loss-rate",
        type=float,
        default=None,
        help="client->server loss rate; defaults to each --drop-rates value",
    )
    parser.add_argument(
        "--reverse-loss-rate",
        type=float,
        default=0.0,
        help="server->client loss rate applied with an independent seed",
    )
    parser.add_argument(
        "--loss-all-types",
        action="store_true",
        help="apply loss to every packet type (DATA, FEC, ACK, NACK, HELLO, control)",
    )
    return parser


def add_workload_arguments(
    parser: argparse.ArgumentParser,
    default_packet_count: int = len(PAYLOADS),
) -> argparse.ArgumentParser:
    """Register the shared deterministic-workload CLI options."""
    parser.add_argument("--packet-count", type=int, default=default_packet_count)
    parser.add_argument("--seed", type=int, default=0, help="base seed for reproducible trials")
    parser.add_argument("--r0-ratio", type=float, default=None)
    parser.add_argument("--r1-ratio", type=float, default=None)
    parser.add_argument("--r2-ratio", type=float, default=None)
    parser.add_argument("--r3-ratio", type=float, default=None)
    return parser


def priority_ratios_from_args(args: argparse.Namespace) -> dict[str, float] | None:
    """Build a normalized priority mix from ``--rN-ratio`` CLI options."""
    raw = {
        "R0_DISPOSABLE": getattr(args, "r0_ratio", None),
        "R1_FRESH": getattr(args, "r1_ratio", None),
        "R2_PROTECTED": getattr(args, "r2_ratio", None),
        "R3_CRITICAL": getattr(args, "r3_ratio", None),
    }
    if all(value is None for value in raw.values()):
        return None
    return normalize_priority_ratios({name: (value or 0.0) for name, value in raw.items()})
