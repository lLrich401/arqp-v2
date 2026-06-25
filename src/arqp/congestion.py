from __future__ import annotations

from .constants import CongestionState, Priority
from .types import NetworkMetrics


def classify_congestion(metrics: NetworkMetrics) -> CongestionState:
    loss = metrics.loss_rate
    jitter = metrics.jitter_ms
    rtt = metrics.smoothed_rtt_ms

    if loss >= 0.12 or rtt >= 500 or jitter >= 150:
        return CongestionState.CRITICAL
    if loss >= 0.05 or rtt >= 250 or jitter >= 80:
        return CongestionState.CONGESTED
    if loss >= 0.02 or rtt >= 120 or jitter >= 40:
        return CongestionState.WARNING
    return CongestionState.NORMAL


def should_drop(priority: Priority, state: CongestionState) -> bool:
    if state == CongestionState.NORMAL:
        return False
    if state == CongestionState.WARNING:
        return priority == Priority.R0_DISPOSABLE
    if state == CongestionState.CONGESTED:
        return priority in (Priority.R0_DISPOSABLE, Priority.R1_FRESH)
    if state == CongestionState.CRITICAL:
        return priority in (Priority.R0_DISPOSABLE, Priority.R1_FRESH)
    return False
