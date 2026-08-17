from __future__ import annotations

from .constants import PacketType
from .types import NetworkMetrics


class MetricsTracker:
    def __init__(self) -> None:
        self.metrics = NetworkMetrics()
        self._loss_samples: list[int] = []
        self._rtt_samples: list[float] = []

    def on_sent(self, payload_len: int, overhead_len: int, packet_type: PacketType | None = None) -> None:
        self.metrics.sent_packets += 1
        if packet_type == PacketType.DATA:
            self.metrics.sent_data_packets += 1
            self.metrics.payload_bytes += payload_len
            self.metrics.overhead_bytes += overhead_len
        elif packet_type is not None:
            self.metrics.sent_control_packets += 1
            self.metrics.overhead_bytes += overhead_len + payload_len
        else:
            self.metrics.payload_bytes += payload_len
            self.metrics.overhead_bytes += overhead_len

    def on_wire_received(self, packet_type: PacketType | None = None) -> None:
        self.metrics.wire_received_packets += 1
        if packet_type == PacketType.DATA:
            self.metrics.wire_received_data_packets += 1
        elif packet_type is not None:
            self.metrics.wire_received_control_packets += 1

    def on_received(self, packet_type: PacketType | None = None) -> None:
        self.metrics.received_packets += 1
        if packet_type == PacketType.DATA:
            self.metrics.received_data_packets += 1
            self.metrics.expected_data_packets = max(
                self.metrics.expected_data_packets,
                self.metrics.received_data_packets + self.metrics.detected_missing_data_count,
            )
            self._recompute_loss_rates()
        elif packet_type is not None:
            self.metrics.received_control_packets += 1

    def on_dropped(self, packet_type: PacketType | None = None) -> None:
        self.metrics.dropped_packets += 1
        if packet_type == PacketType.DATA:
            self.metrics.dropped_data_packets += 1
        elif packet_type is not None:
            self.metrics.dropped_control_packets += 1

    def on_auth_failed(self) -> None:
        self.metrics.auth_failed_packets += 1

    def on_rtt_sample(self, rtt_ms: float) -> None:
        alpha = 0.125
        prev = self.metrics.smoothed_rtt_ms
        self.metrics.smoothed_rtt_ms = (1 - alpha) * prev + alpha * rtt_ms
        self.metrics.jitter_ms = abs(rtt_ms - prev)
        self._rtt_samples.append(rtt_ms)

    def on_loss_sample(self, lost: bool) -> None:
        self._loss_samples.append(1 if lost else 0)
        self._loss_samples = self._loss_samples[-100:]
        self.metrics.loss_rate = sum(self._loss_samples) / len(self._loss_samples)

    def on_raw_loss_detected(self, count: int = 1) -> None:
        if count <= 0:
            return
        self.metrics.raw_loss_events += count
        self.metrics.detected_missing_data_count += count
        self.metrics.expected_data_packets = max(
            self.metrics.expected_data_packets,
            self.metrics.received_data_packets + self.metrics.detected_missing_data_count,
        )
        self._recompute_loss_rates()

    def on_loss_recovered(self, count: int = 1) -> None:
        if count <= 0:
            return
        self.metrics.recovered_loss_events += count
        self.metrics.recovery_success_count += count
        self.metrics.recovered_data_count += count
        self._recompute_loss_rates()

    def on_final_loss(self, count: int = 1) -> None:
        if count <= 0:
            return
        self.metrics.final_loss_events += count
        self.metrics.recovery_fail_count += count
        self.metrics.unrecovered_data_count += count
        self._recompute_loss_rates()

    def on_delivery_outcome(self, on_time: bool, count: int = 1) -> None:
        """Record whether a delivered DATA packet met its deadline."""
        if count <= 0:
            return
        if on_time:
            self.metrics.on_time_data_packets += count
        else:
            self.metrics.late_data_packets += count
        self._recompute_realtime_rates()

    def on_late_recovery(self, count: int = 1) -> None:
        """Record a FEC/NACK recovery that completed after the deadline."""
        if count <= 0:
            return
        self.metrics.late_recovered_data_count += count
        self.metrics.late_data_packets += count
        self._recompute_realtime_rates()

    def on_retransmission_recovered(self, count: int = 1) -> None:
        if count <= 0:
            return
        repaired = min(count, self.metrics.unrecovered_data_count)
        self.metrics.unrecovered_data_count -= repaired
        self.metrics.final_loss_events = max(0, self.metrics.final_loss_events - repaired)
        self.metrics.recovery_fail_count = max(0, self.metrics.recovery_fail_count - repaired)
        self._recompute_loss_rates()

    def set_expected_data_packets(self, count: int) -> None:
        self.metrics.expected_data_packets = max(0, count)
        self._recompute_loss_rates()

    def _recompute_loss_rates(self) -> None:
        expected = self.metrics.expected_data_packets
        detected = self.metrics.detected_missing_data_count
        self.metrics.raw_loss_rate = detected / expected if expected > 0 else 0.0
        self.metrics.recovered_loss_rate = self.metrics.recovered_data_count / detected if detected > 0 else 0.0
        self.metrics.final_loss_rate = self.metrics.unrecovered_data_count / expected if expected > 0 else 0.0
        self.metrics.loss_rate = self.metrics.raw_loss_rate
        self._recompute_realtime_rates()

    def _recompute_realtime_rates(self) -> None:
        """Recompute deadline-aware realtime rates.

        ``on_time_delivery_rate`` and ``late_delivery_rate`` are relative to all
        expected DATA packets, so ``on_time + late + loss == 1`` when the
        expected count is known. ``realtime_success_rate`` is the fraction of
        expected packets that arrived before their deadline, i.e. it equals
        ``on_time_delivery_rate``. ``deadline_miss_rate`` keeps its historical
        meaning: late deliveries divided by expected packets.
        """
        expected = self.metrics.expected_data_packets
        on_time = self.metrics.on_time_data_packets
        late = self.metrics.late_data_packets
        denominator = expected if expected > 0 else on_time + late
        if denominator <= 0:
            self.metrics.on_time_delivery_rate = 0.0
            self.metrics.late_delivery_rate = 0.0
            self.metrics.realtime_success_rate = 0.0
            self.metrics.deadline_miss_rate = 0.0
            return
        self.metrics.on_time_delivery_rate = on_time / denominator
        self.metrics.late_delivery_rate = late / denominator
        self.metrics.realtime_success_rate = on_time / denominator
        self.metrics.deadline_miss_rate = late / denominator

    def delivery_loss_rate(self) -> float:
        """Fraction of expected DATA packets that never arrived at all."""
        expected = self.metrics.expected_data_packets
        if expected <= 0:
            return 0.0
        delivered = self.metrics.on_time_data_packets + self.metrics.late_data_packets
        return max(0.0, 1.0 - delivered / expected)

    def overhead_ratio(self) -> float:
        total = self.metrics.payload_bytes + self.metrics.overhead_bytes
        if total <= 0:
            return 0.0
        return self.metrics.overhead_bytes / total
