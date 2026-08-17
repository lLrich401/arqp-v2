from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass

from .constants import PacketType, Priority
from .fec import (
    FECGroupKey,
    decode_repair_payload_metadata,
    encode_repair_payload,
    fec_coefficient_row,
    gf_mul_table,
    recover_one_missing,
    solve_recovery_matrix,
)
from .packet import Packet, now_ms_epoch
from .types import NetworkMetrics

R2_FEC_LOSS_THRESHOLD = 0.02
R1_FEC_LOSS_THRESHOLD = 0.05
FEC_SAFETY_FACTOR = 1.5
MAX_FEC_OVERHEAD = 0.25
FINAL_LOSS_RECOVERY_MULTIPLIER = 2.0
MAX_JITTER_LOSS_BONUS = 0.10
LOSS_DECAY_FACTOR = 0.90
FEC_PROFILE_BALANCED = "balanced"
FEC_PROFILE_STRONG = "strong"


@dataclass(frozen=True, slots=True)
class FECPolicy:
    enabled: bool
    group_size: int
    deadline_bound: bool = True
    loss_threshold: float = 0.0
    min_repair_count: int = 1
    max_overhead: float = MAX_FEC_OVERHEAD


BALANCED_FEC_POLICIES: dict[Priority, FECPolicy] = {
    Priority.R3_CRITICAL: FECPolicy(False, 4),
    Priority.R2_PROTECTED: FECPolicy(
        True,
        4,
        loss_threshold=R2_FEC_LOSS_THRESHOLD,
        min_repair_count=0,
        max_overhead=0.50,
    ),
    Priority.R1_FRESH: FECPolicy(True, 3, loss_threshold=R1_FEC_LOSS_THRESHOLD),
    Priority.R0_DISPOSABLE: FECPolicy(False, 0),
}

STRONG_FEC_POLICIES: dict[Priority, FECPolicy] = {
    Priority.R3_CRITICAL: FECPolicy(False, 4),
    Priority.R2_PROTECTED: FECPolicy(
        True,
        4,
        loss_threshold=0.01,
        min_repair_count=1,
        max_overhead=0.75,
    ),
    Priority.R1_FRESH: FECPolicy(
        True,
        3,
        loss_threshold=0.03,
        min_repair_count=1,
        max_overhead=0.50,
    ),
    Priority.R0_DISPOSABLE: FECPolicy(False, 0),
}

FEC_PROFILES: dict[str, dict[Priority, FECPolicy]] = {
    FEC_PROFILE_BALANCED: BALANCED_FEC_POLICIES,
    FEC_PROFILE_STRONG: STRONG_FEC_POLICIES,
}
FEC_POLICIES = BALANCED_FEC_POLICIES


def fec_profile_names() -> tuple[str, ...]:
    return tuple(sorted(FEC_PROFILES))


class FECGroupManager:
    def __init__(
        self,
        connection_id: int,
        loss_rate: float = 0.0,
        safety_factor: float = FEC_SAFETY_FACTOR,
        debug: bool = False,
        profile: str = FEC_PROFILE_BALANCED,
    ) -> None:
        if profile not in FEC_PROFILES:
            allowed = ", ".join(fec_profile_names())
            raise ValueError(f"unknown FEC profile {profile!r}; expected one of: {allowed}")
        self.connection_id = connection_id
        self.loss_rate = loss_rate
        self.safety_factor = safety_factor
        self.debug = debug
        self.profile = profile
        self._policies = FEC_PROFILES[profile]
        self.groups: dict[FECGroupKey, list[Packet]] = defaultdict(list)
        self._next_group_id: dict[Priority, int] = defaultdict(lambda: 1)
        self.loss_rate_by_priority: dict[Priority, float] = {}

    def add_packet(self, packet: Packet) -> FECGroupKey | None:
        loss_rate = self.effective_loss_rate(packet.priority)
        if not self._fec_enabled(packet.priority, loss_rate):
            packet.fec_group_id = 0
            packet.fec_index = 0
            packet.fec_k = 0
            packet.fec_m = 0
            return None
        if packet.is_expired():
            return None

        policy = self.policy(packet.priority)
        group_id = self._next_group_id[packet.priority]
        key = FECGroupKey(packet.priority, group_id)
        group = self.groups[key]

        packet.fec_group_id = group_id
        packet.fec_index = len(group)
        packet.fec_k = policy.group_size
        packet.fec_m = self.repair_count(packet.priority, loss_rate)
        group.append(packet)
        if self.debug:
            print(
                "fec-add "
                f"priority={packet.priority.name} "
                f"group={group_id} "
                f"count={len(group)}/{policy.group_size} "
                f"seq={packet.seq}"
            )
        return key

    def should_emit_repair(
        self,
        priority: Priority,
        group_id: int,
        metrics: NetworkMetrics | None = None,
    ) -> bool:
        loss_rate = self.effective_loss_rate(priority, metrics)
        if not self._fec_enabled(priority, loss_rate):
            return False
        policy = self.policy(priority)
        key = FECGroupKey(priority, group_id)
        group = self._valid_group_packets(key)
        return len(group) >= policy.group_size

    def update_from_metrics(self, metrics: NetworkMetrics, priority: Priority | None = None) -> float:
        observed = self.adaptive_loss_rate(metrics)
        if priority is None:
            self.loss_rate = max(observed, self.loss_rate * LOSS_DECAY_FACTOR)
            return self.loss_rate

        current = self.loss_rate_by_priority.get(priority, self.loss_rate * LOSS_DECAY_FACTOR)
        updated = max(observed, current * LOSS_DECAY_FACTOR)
        self.loss_rate_by_priority[priority] = updated
        return updated

    def effective_loss_rate(self, priority: Priority, metrics: NetworkMetrics | None = None) -> float:
        observed = self.adaptive_loss_rate(metrics) if metrics is not None else 0.0
        return max(observed, self.loss_rate_by_priority.get(priority, self.loss_rate))

    def adaptive_loss_rate(self, metrics: NetworkMetrics) -> float:
        observed = max(metrics.loss_rate, metrics.raw_loss_rate, metrics.estimated_loss_rate)
        if metrics.final_loss_rate > 0:
            observed = max(observed, metrics.final_loss_rate * FINAL_LOSS_RECOVERY_MULTIPLIER)
        if metrics.smoothed_rtt_ms > 0 and metrics.jitter_ms > metrics.smoothed_rtt_ms:
            jitter_ratio = metrics.jitter_ms / metrics.smoothed_rtt_ms
            observed += min(MAX_JITTER_LOSS_BONUS, jitter_ratio * 0.02)
        return min(1.0, observed)

    def build_repair_packet(self, priority: Priority, group_id: int) -> Packet | None:
        packets = self.build_repair_packets(priority, group_id)
        return packets[0] if packets else None

    def build_repair_packets(self, priority: Priority, group_id: int) -> list[Packet]:
        key = FECGroupKey(priority, group_id)
        policy = self.policy(priority)
        group = self._valid_group_packets(key)
        if len(group) < policy.group_size:
            return []

        fec_m = self.repair_count(priority, self.effective_loss_rate(priority))
        return [
            Packet(
                PacketType.FEC,
                priority,
                self.connection_id,
                0,
                encode_repair_payload(group[: policy.group_size], repair_index),
                fec_group_id=group_id,
                fec_index=policy.group_size + repair_index,
                fec_k=policy.group_size,
                fec_m=fec_m,
                sent_at_ms=now_ms_epoch(),
            )
            for repair_index in range(fec_m)
        ]

    def finish_group(self, priority: Priority, group_id: int) -> None:
        key = FECGroupKey(priority, group_id)
        self.groups.pop(key, None)
        if self._next_group_id[priority] <= group_id:
            self._next_group_id[priority] = group_id + 1

    def try_recover_missing(
        self,
        group_key: FECGroupKey,
        received_packets: list[Packet],
        repair_payload: bytes,
    ) -> bytes | None:
        policy = self.policy(group_key.priority)
        indexes = {packet.fec_index for packet in received_packets}
        missing_indexes = set(range(policy.group_size)) - indexes
        if len(received_packets) != policy.group_size - 1 or len(missing_indexes) != 1:
            return None
        missing_index = next(iter(missing_indexes))
        lengths, _seqs, repair = decode_repair_payload_metadata(repair_payload)
        if lengths is not None and len(lengths) != policy.group_size:
            return None
        recovered = recover_one_missing([packet.payload for packet in received_packets], repair)
        if lengths is not None and 0 <= missing_index < len(lengths):
            return recovered[: lengths[missing_index]]
        return recovered

    def try_recover_missing_packets(
        self,
        group_key: FECGroupKey,
        received_packets: list[Packet],
        repair_packets: list[Packet],
    ) -> dict[int, bytes] | None:
        policy = self.policy(group_key.priority)
        known_by_index: dict[int, Packet] = {}
        for packet in received_packets:
            if packet.fec_index < 0 or packet.fec_index >= policy.group_size:
                return None
            if packet.fec_index in known_by_index:
                return None
            known_by_index[packet.fec_index] = packet

        missing_indexes = sorted(set(range(policy.group_size)) - set(known_by_index))
        if not missing_indexes:
            return {}
        if len(repair_packets) < len(missing_indexes):
            return None

        lengths: list[int] | None = None
        rows: list[list[int]] = []
        rhs_chunks: list[bytes] = []
        for repair_packet in repair_packets:
            repair_index = max(0, repair_packet.fec_index - policy.group_size)
            repair_lengths, _seqs, repair = decode_repair_payload_metadata(repair_packet.payload)
            if repair_lengths is not None:
                if len(repair_lengths) != policy.group_size:
                    return None
                if lengths is None:
                    lengths = repair_lengths
                elif lengths != repair_lengths:
                    return None

            rhs = bytearray(repair)
            known_packets = list(known_by_index.values())
            known_coefficients = fec_coefficient_row(
                repair_index,
                tuple(packet.fec_index for packet in known_packets),
            )
            for packet, coefficient in zip(known_packets, known_coefficients, strict=True):
                table = gf_mul_table(coefficient)
                if len(packet.payload) > len(rhs):
                    rhs.extend(b"\x00" * (len(packet.payload) - len(rhs)))
                for offset, value in enumerate(packet.payload):
                    rhs[offset] ^= table[value]

            rows.append(list(fec_coefficient_row(repair_index, tuple(missing_indexes))))
            rhs_chunks.append(bytes(rhs))

        recovered_chunks = solve_recovery_matrix(rows, rhs_chunks, len(missing_indexes))
        if recovered_chunks is None:
            return None

        recovered_by_index: dict[int, bytes] = {}
        for missing_index, payload in zip(missing_indexes, recovered_chunks, strict=True):
            if lengths is not None:
                payload = payload[: lengths[missing_index]]
            recovered_by_index[missing_index] = payload
        return recovered_by_index

    def repair_count(self, priority: Priority, loss_rate: float) -> int:
        if not self._fec_enabled(priority, loss_rate):
            return 0
        policy = self.policy(priority)
        raw_m = math.ceil(policy.group_size * loss_rate * self.safety_factor)
        max_m = math.ceil(policy.group_size * policy.max_overhead)
        return min(max(policy.min_repair_count, raw_m), max_m)

    def _valid_group_packets(self, key: FECGroupKey) -> list[Packet]:
        group = self.groups.get(key, [])
        policy = self.policy(key.priority)
        if not policy.deadline_bound:
            return list(group)
        now = now_ms_epoch()
        valid = [packet for packet in group if not packet.is_expired(now)]
        if len(valid) != len(group):
            self.groups[key] = valid
        return valid

    def policy(self, priority: Priority) -> FECPolicy:
        return self._policies[priority]

    def _fec_enabled(self, priority: Priority, loss_rate: float) -> bool:
        policy = self.policy(priority)
        return policy.enabled and loss_rate >= policy.loss_threshold
