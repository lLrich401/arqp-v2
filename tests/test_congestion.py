from arqp import ARQPConnection, Priority
from arqp.congestion import StableCongestionController
from arqp.constants import MAX_PACKET_SIZE, CongestionState
from arqp.types import NetworkMetrics


class MemoryTransport:
    def send(self, data: bytes, addr: tuple[str, int]) -> None:
        return

    def recv(self, max_size: int = MAX_PACKET_SIZE) -> tuple[bytes, tuple[str, int]]:
        raise TimeoutError()

    def close(self) -> None:
        return


def test_stable_controller_sheds_low_priority_under_congestion():
    controller = StableCongestionController()
    metrics = NetworkMetrics(loss_rate=0.05)

    fresh = controller.decide(Priority.R1_FRESH, metrics, now_ms=1000)
    protected = controller.decide(Priority.R2_PROTECTED, metrics, now_ms=1000)

    assert fresh.state == CongestionState.CONGESTED
    assert not fresh.allow_send
    assert fresh.reason == "shed-low-priority"
    assert protected.allow_send


def test_stable_controller_paces_repeated_protected_sends():
    controller = StableCongestionController()
    metrics = NetworkMetrics(loss_rate=0.03)

    first = controller.decide(Priority.R2_PROTECTED, metrics, now_ms=1000)
    second = controller.decide(Priority.R2_PROTECTED, metrics, now_ms=1000)

    assert first.state == CongestionState.WARNING
    assert first.delay_ms == 0
    assert second.allow_send
    assert second.delay_ms == 2
    assert second.reason == "paced"


def test_stable_controller_uses_hysteresis_before_recovery():
    controller = StableCongestionController(recovery_hysteresis=2)
    critical = NetworkMetrics(loss_rate=0.12)
    normal = NetworkMetrics(loss_rate=0.0)

    first = controller.decide(Priority.R2_PROTECTED, critical, now_ms=1000)
    second = controller.decide(Priority.R2_PROTECTED, normal, now_ms=1100)
    third = controller.decide(Priority.R2_PROTECTED, normal, now_ms=1200)

    assert first.state == CongestionState.CRITICAL
    assert second.state == CongestionState.CRITICAL
    assert third.state == CongestionState.NORMAL


def test_connection_exposes_disabled_and_enabled_congestion_decisions():
    transport = MemoryTransport()
    disabled = ARQPConnection(transport, connection_id=123)
    enabled = ARQPConnection(transport, connection_id=123, congestion_control=True)
    enabled.metrics.metrics.loss_rate = 0.05

    disabled_decision = disabled.congestion_decision(Priority.R1_FRESH, now_ms=1000)
    enabled_decision = enabled.congestion_decision(Priority.R1_FRESH, now_ms=1000)

    assert disabled_decision.allow_send
    assert disabled_decision.reason == "disabled"
    assert not enabled_decision.allow_send
    assert enabled_decision.state == CongestionState.CONGESTED
