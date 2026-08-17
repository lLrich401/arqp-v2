"""Observation-driven packet-loss estimation for adaptive FEC.

The default ``online`` estimator starts at zero and only learns from events a
real endpoint can observe: delivered DATA packets, receiver-side sequence gaps,
ACK/NACK feedback and FEC recovery outcomes. It therefore contains no oracle
knowledge of the emulated drop rate.

The ``oracle`` estimator is an explicit comparison baseline: it reports a
configured loss rate that the experiment harness already knows. It must never
be the default, because it leaks ground truth into the adaptive controller.
"""

from __future__ import annotations

from dataclasses import dataclass, field

LOSS_ESTIMATOR_ONLINE = "online"
LOSS_ESTIMATOR_ORACLE = "oracle"
LOSS_ESTIMATOR_MODES = (LOSS_ESTIMATOR_ONLINE, LOSS_ESTIMATOR_ORACLE)

DEFAULT_EWMA_ALPHA = 0.125
DEFAULT_MAX_ESTIMATE = 1.0


@dataclass(slots=True)
class LossEstimator:
    """EWMA loss-rate estimator with ``online`` and ``oracle`` modes."""

    mode: str = LOSS_ESTIMATOR_ONLINE
    alpha: float = DEFAULT_EWMA_ALPHA
    oracle_loss_rate: float = 0.0
    initial_estimate: float = 0.0
    max_estimate: float = DEFAULT_MAX_ESTIMATE
    _estimate: float = field(init=False, default=0.0)
    observed_delivered: int = field(init=False, default=0)
    observed_lost: int = field(init=False, default=0)
    observed_recovered: int = field(init=False, default=0)
    sample_count: int = field(init=False, default=0)

    def __post_init__(self) -> None:
        if self.mode not in LOSS_ESTIMATOR_MODES:
            allowed = ", ".join(LOSS_ESTIMATOR_MODES)
            raise ValueError(f"unknown loss estimator mode {self.mode!r}; expected one of: {allowed}")
        if not 0.0 < self.alpha <= 1.0:
            raise ValueError("alpha must be in (0, 1]")
        self.oracle_loss_rate = _clamp(self.oracle_loss_rate, 0.0, self.max_estimate)
        self.initial_estimate = _clamp(self.initial_estimate, 0.0, self.max_estimate)
        self._estimate = self.initial_estimate

    @property
    def is_oracle(self) -> bool:
        return self.mode == LOSS_ESTIMATOR_ORACLE

    @property
    def estimate(self) -> float:
        """Current loss-rate estimate in ``[0, max_estimate]``."""
        if self.is_oracle:
            return self.oracle_loss_rate
        return self._estimate

    def loss_rate(self) -> float:
        return self.estimate

    @property
    def empirical_loss_rate(self) -> float:
        total = self.observed_delivered + self.observed_lost
        return self.observed_lost / total if total > 0 else 0.0

    def observe(self, lost: int, total: int) -> float:
        """Feed a batch of observations: *lost* losses out of *total* packets."""
        if total <= 0:
            return self.estimate
        lost = max(0, min(lost, total))
        self.observed_lost += lost
        self.observed_delivered += total - lost
        sample = lost / total
        self._estimate = (1.0 - self.alpha) * self._estimate + self.alpha * sample
        self._estimate = _clamp(self._estimate, 0.0, self.max_estimate)
        self.sample_count += 1
        return self.estimate

    def observe_delivered(self, count: int = 1) -> float:
        """A DATA packet arrived without a detected gap."""
        if count <= 0:
            return self.estimate
        return self.observe(0, count)

    def observe_loss(self, count: int = 1) -> float:
        """A sequence gap, NACK request or timeout revealed missing packets."""
        if count <= 0:
            return self.estimate
        return self.observe(count, count)

    def observe_sequence_gap(self, missing_count: int, received_count: int = 1) -> float:
        """A receive-window gap of *missing_count* packets was detected."""
        if missing_count <= 0:
            return self.estimate
        total = missing_count + max(0, received_count)
        return self.observe(missing_count, total)

    def observe_fec_recovery(self, count: int = 1) -> float:
        """FEC repaired *count* packets; the underlying loss still happened."""
        if count <= 0:
            return self.estimate
        self.observed_recovered += count
        return self.estimate

    def observe_nack(self, count: int = 1) -> float:
        """The sender learned about *count* missing packets from a NACK."""
        return self.observe_loss(count)

    def reset(self) -> None:
        self._estimate = self.initial_estimate
        self.observed_delivered = 0
        self.observed_lost = 0
        self.observed_recovered = 0
        self.sample_count = 0

    def snapshot(self) -> dict[str, float | str]:
        return {
            "mode": self.mode,
            "estimate": self.estimate,
            "empirical_loss_rate": self.empirical_loss_rate,
            "observed_delivered": float(self.observed_delivered),
            "observed_lost": float(self.observed_lost),
            "observed_recovered": float(self.observed_recovered),
            "sample_count": float(self.sample_count),
        }


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, float(value)))


def build_loss_estimator(
    mode: str = LOSS_ESTIMATOR_ONLINE,
    oracle_loss_rate: float = 0.0,
    alpha: float = DEFAULT_EWMA_ALPHA,
) -> LossEstimator:
    """Build a loss estimator; ``online`` always starts from a zero estimate."""
    return LossEstimator(mode=mode, alpha=alpha, oracle_loss_rate=oracle_loss_rate)
