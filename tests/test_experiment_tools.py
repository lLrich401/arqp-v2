from experiments.generate_report import build_report
from experiments.long_run_netem import NETEM_PROFILES, build_netem_cleanup_command, build_netem_command


def test_netem_command_includes_loss_correlation_and_delay():
    command = build_netem_command("eth0", NETEM_PROFILES["burst_10"])

    assert command == [
        "tc",
        "qdisc",
        "replace",
        "dev",
        "eth0",
        "root",
        "netem",
        "loss",
        "10%",
        "40%",
        "delay",
        "60ms",
        "15ms",
        "distribution",
        "normal",
    ]
    assert build_netem_cleanup_command("eth0") == ["tc", "qdisc", "del", "dev", "eth0", "root"]


def test_generate_report_summarizes_reference_drop_rate_and_wan_rows():
    summary_rows = [
        {
            "drop_rate": 0.0,
            "true_final_loss_rate": 0.0,
            "udp_final_loss_rate": 0.0,
            "arqp_critical_delivery_rate": 1.0,
            "udp_critical_delivery_rate": 1.0,
            "tcp_deadline_miss_rate": 0.0,
            "arqp_deadline_miss_rate": 0.0,
            "arqp_overhead_ratio": 0.7,
        },
        {
            "drop_rate": 0.3,
            "true_final_loss_rate": 0.09,
            "udp_final_loss_rate": 0.29,
            "arqp_critical_delivery_rate": 1.0,
            "udp_critical_delivery_rate": 0.71,
            "tcp_deadline_miss_rate": 0.52,
            "arqp_deadline_miss_rate": 0.08,
            "arqp_overhead_ratio": 0.82,
        },
    ]
    benchmarks = [{"name": "packet_encode_decode", "messages": 10, "payload_bytes": 16}]
    wan_rows = [{"profile": "random_5", "sent_packets": 100.0, "received_echoes": 95.0, "delivery_rate": 0.95}]

    report = build_report(summary_rows, benchmarks, wan_rows)

    assert "ARQP-v2 Performance Report" in report
    assert "30.00%" in report
    assert "68.97%" in report
    assert "random_5" in report
