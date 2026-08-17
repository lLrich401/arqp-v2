from dataclasses import dataclass

from .constants import Priority


@dataclass(slots=True)
class SendPolicy:
    priority: Priority
    require_ack: bool
    allow_nack_repair: bool
    allow_fec: bool
    deadline_ms: int


@dataclass(slots=True)
class NetworkMetrics:
    smoothed_rtt_ms: float = 50.0
    jitter_ms: float = 0.0
    loss_rate: float = 0.0
    estimated_loss_rate: float = 0.0
    raw_loss_rate: float = 0.0
    recovered_loss_rate: float = 0.0
    final_loss_rate: float = 0.0
    nack_rate: float = 0.0
    on_time_delivery_rate: float = 0.0
    late_delivery_rate: float = 0.0
    realtime_success_rate: float = 0.0
    deadline_miss_rate: float = 0.0
    sent_packets: int = 0
    received_packets: int = 0
    wire_received_packets: int = 0
    sent_data_packets: int = 0
    sent_control_packets: int = 0
    received_data_packets: int = 0
    received_control_packets: int = 0
    wire_received_data_packets: int = 0
    wire_received_control_packets: int = 0
    dropped_packets: int = 0
    dropped_data_packets: int = 0
    dropped_control_packets: int = 0
    auth_failed_packets: int = 0
    retransmitted_packets: int = 0
    fec_packets: int = 0
    expected_data_packets: int = 0
    detected_missing_data_count: int = 0
    recovered_data_count: int = 0
    unrecovered_data_count: int = 0
    raw_loss_events: int = 0
    recovered_loss_events: int = 0
    final_loss_events: int = 0
    recovery_success_count: int = 0
    recovery_fail_count: int = 0
    on_time_data_packets: int = 0
    late_data_packets: int = 0
    late_recovered_data_count: int = 0
    payload_bytes: int = 0
    overhead_bytes: int = 0
