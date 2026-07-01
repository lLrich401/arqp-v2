from __future__ import annotations

import time
from dataclasses import dataclass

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


@dataclass(frozen=True, slots=True)
class CongestionDecision:
    state: CongestionState
    allow_send: bool
    delay_ms: int = 0
    reason: str = "send"


class StableCongestionController:
    """Small sender-side pacing helper for realtime traffic.

    The controller intentionally does not retransmit or reorder packets. It gives
    callers a stable send/drop/delay decision so applications can shed low-value
    traffic and pace protected traffic under loss, RTT, or jitter pressure.
    """

    def __init__(
        self,
        max_delay_ms: int = 200,
        recovery_hysteresis: int = 2,
    ) -> None:
        self.max_delay_ms = max(0, max_delay_ms)
        self.recovery_hysteresis = max(1, recovery_hysteresis)
        self._state = CongestionState.NORMAL
        self._recovery_samples = 0
        self._next_send_ms: dict[Priority, int] = {}

    def decide(
        self,
        priority: Priority,
        metrics: NetworkMetrics,
        now_ms: int | None = None,
    ) -> CongestionDecision:
        state = self._stabilized_state(classify_congestion(metrics))
        if should_drop(priority, state):
            return CongestionDecision(state, False, 0, "shed-low-priority")

        now = self._now_ms() if now_ms is None else now_ms
        interval_ms = self.pacing_interval_ms(priority, state)
        ready_at_ms = self._next_send_ms.get(priority, now)
        delay_ms = max(0, ready_at_ms - now)
        if delay_ms > self.max_delay_ms:
            return CongestionDecision(state, False, self.max_delay_ms, "pacing-window-full")

        self._next_send_ms[priority] = max(now, ready_at_ms) + interval_ms
        if delay_ms > 0:
            return CongestionDecision(state, True, delay_ms, "paced")
        return CongestionDecision(state, True, 0, "send")

    @staticmethod
    def pacing_interval_ms(priority: Priority, state: CongestionState) -> int:
        if state == CongestionState.NORMAL:
            return 0
        if state == CongestionState.WARNING:
            return {
                Priority.R3_CRITICAL: 0,
                Priority.R2_PROTECTED: 2,
                Priority.R1_FRESH: 8,
                Priority.R0_DISPOSABLE: 20,
            }[priority]
        if state == CongestionState.CONGESTED:
            return {
                Priority.R3_CRITICAL: 2,
                Priority.R2_PROTECTED: 10,
                Priority.R1_FRESH: 40,
                Priority.R0_DISPOSABLE: 80,
            }[priority]
        return {
            Priority.R3_CRITICAL: 5,
            Priority.R2_PROTECTED: 25,
            Priority.R1_FRESH: 80,
            Priority.R0_DISPOSABLE: 120,
        }[priority]

    def _stabilized_state(self, raw_state: CongestionState) -> CongestionState:
        if raw_state.value > self._state.value:
            self._state = raw_state
            self._recovery_samples = 0
            return self._state

        if raw_state.value < self._state.value:
            self._recovery_samples += 1
            if self._recovery_samples >= self.recovery_hysteresis:
                self._state = raw_state
                self._recovery_samples = 0
            return self._state

        self._recovery_samples = 0
        return self._state

    @staticmethod
    def _now_ms() -> int:
        return time.monotonic_ns() // 1_000_000
