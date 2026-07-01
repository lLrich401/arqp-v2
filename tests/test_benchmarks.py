import json
from pathlib import Path

from arqp import SecurityMode
from experiments.arqp_benchmark import loopback_benchmark, packet_benchmark, write_results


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


def test_benchmark_results_can_be_written_as_json():
    output = Path("results/test_benchmark.json")
    results = [packet_benchmark(2, 8, SecurityMode.HMAC)]

    try:
        write_results(results, output)

        saved = json.loads(output.read_text(encoding="utf-8"))
        assert saved[0]["name"] == "packet_encode_decode"
        assert saved[0]["messages"] == 2
    finally:
        output.unlink(missing_ok=True)
