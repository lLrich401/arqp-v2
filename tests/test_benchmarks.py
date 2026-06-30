from arqp import SecurityMode
from experiments.arqp_benchmark import loopback_benchmark, packet_benchmark


def test_packet_benchmark_smoke():
    result = packet_benchmark(5, 16, SecurityMode.HMAC)

    assert result["name"] == "packet_encode_decode"
    assert result["messages"] == 5
    assert result["payload_bytes"] == 16
    assert result["messages_per_second"] > 0


def test_loopback_benchmark_smoke():
    result = loopback_benchmark(5, 16, SecurityMode.HMAC)

    assert result["name"] == "connection_loopback"
    assert result["messages"] == 5
    assert result["payload_bytes"] == 16
    assert result["messages_per_second"] > 0
    assert result["overhead_ratio"] >= 0
