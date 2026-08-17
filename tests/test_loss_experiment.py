import importlib.util
import sys
from pathlib import Path

from arqp import SecurityMode


def load_module(name: str):
    path = Path(__file__).resolve().parents[1] / "experiments" / name
    spec = importlib.util.spec_from_file_location(Path(name).stem, path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def load_run_trial():
    module = load_module("run_loss_experiment.py")
    return module.run_trial


def test_loss_experiment_drop_rate_creates_detected_data_loss():
    run_trial = load_run_trial()
    trials = [run_trial(0.3, SecurityMode.HMAC, seed=seed) for seed in range(20)]

    raw_loss_rate = sum(row["raw_loss_rate"] for row in trials) / len(trials)
    detected_missing = sum(row["detected_missing_data_count"] for row in trials) / len(trials)

    assert raw_loss_rate > 0.0
    assert detected_missing > 0.0
    assert trials[0]["expected_data_packets"] == 8


def test_loss_experiment_reports_data_and_control_counters():
    run_trial = load_run_trial()
    row = run_trial(0.0, SecurityMode.HMAC, seed=0)
    # The online estimator starts at zero, so a 5% run with this seed may see no
    # loss at all and emit no control traffic. The oracle estimator is the
    # explicit comparison mode that guarantees adaptive FEC is exercised here.
    control_row = run_trial(0.05, SecurityMode.HMAC, seed=0, loss_estimator="oracle")

    assert row["sent_data_packets"] > 0
    assert control_row["sent_control_packets"] > 0
    assert row["wire_received_packets"] >= row["received_packets"]
    assert row["wire_received_data_packets"] >= row["received_data_packets"]
    assert row["wire_received_control_packets"] >= row["received_control_packets"]
    assert row["dropped_packets"] >= 0
    assert row["received_data_packets"] == row["expected_data_packets"]
    assert control_row["received_control_packets"] > 0
    assert row["average_delivery_latency_ms"] > 0
    assert row["p95_delivery_latency_ms"] >= row["average_delivery_latency_ms"]
    assert row["deadline_success_count"] == row["expected_data_packets"]
    assert row["deadline_miss_count"] == 0
    assert row["critical_deadline_success_rate"] == 1.0


def test_loss_experiment_aead_runs_with_shared_key(monkeypatch):
    monkeypatch.setenv("ARQP_SHARED_KEY", "0123456789abcdef0123456789abcdef")
    module = load_module("run_loss_experiment.py")
    output = Path("results/test_arqp_aead_loss_experiment.csv")

    rows = module.run_experiment([0.3], 2, SecurityMode.AEAD, output)

    assert len(rows) == 1
    assert rows[0]["sent_packets"] > 0
    assert rows[0]["auth_failed_packets"] == 0


def test_true_final_loss_rate_matches_delivery_rate_at_high_loss():
    run_trial = load_run_trial()
    row = run_trial(0.8, SecurityMode.HMAC, seed=1)

    assert 0.0 <= row["true_final_loss_rate"] <= 1.0
    assert 0.0 <= row["critical_delivery_rate"] <= 1.0
    assert 0.0 <= row["r2_delivery_rate"] <= 1.0
    assert 0.0 <= row["r3_delivery_rate"] <= 1.0
    assert row["true_final_loss_rate"] == 1 - (row["delivered_data_packets"] / row["expected_data_packets"])
    assert row["r2_true_final_loss_rate"] == 1 - row["r2_delivery_rate"]


def test_true_final_loss_rate_generally_increases_with_drop_rate():
    run_trial = load_run_trial()
    low_rows = [run_trial(0.3, SecurityMode.HMAC, seed=seed) for seed in range(20)]
    high_rows = [run_trial(0.8, SecurityMode.HMAC, seed=seed) for seed in range(20)]

    low_avg = sum(row["true_final_loss_rate"] for row in low_rows) / len(low_rows)
    high_avg = sum(row["true_final_loss_rate"] for row in high_rows) / len(high_rows)

    assert high_avg > low_avg


def test_arqp_experiment_nack_fallback_beats_udp_baseline_at_moderate_loss():
    run_trial = load_run_trial()
    udp_module = load_module("udp_baseline.py")
    arqp_rows = [run_trial(0.3, SecurityMode.HMAC, seed=seed) for seed in range(30)]
    udp_rows = [udp_module.run_trial(0.3, seed=seed) for seed in range(30)]

    arqp_avg = sum(row["true_final_loss_rate"] for row in arqp_rows) / len(arqp_rows)
    udp_avg = sum(row["true_final_loss_rate"] for row in udp_rows) / len(udp_rows)

    assert arqp_avg < udp_avg * 0.75


def test_recovery_metrics_are_exposed():
    run_trial = load_run_trial()
    rows = [run_trial(0.3, SecurityMode.HMAC, seed=seed) for seed in range(20)]

    attempts = sum(row["recovery_attempt_count"] for row in rows)
    successes = sum(row["recovery_success_count"] for row in rows)

    assert attempts > 0
    assert successes >= 0
    assert all(0.0 <= row["recovery_success_rate"] <= 1.0 for row in rows)
    assert all("recovered_critical_packets" in row for row in rows)
    assert all("recovered_normal_packets" in row for row in rows)


def test_tcp_baseline_models_deadline_misses_under_loss():
    tcp_module = load_module("tcp_baseline.py")
    low = [tcp_module.run_trial(0.0, seed=seed) for seed in range(20)]
    high = [tcp_module.run_trial(0.6, seed=seed) for seed in range(20)]

    low_miss = sum(row["deadline_miss_rate"] for row in low) / len(low)
    high_miss = sum(row["deadline_miss_rate"] for row in high) / len(high)
    low_latency = sum(row["average_latency_ms"] for row in low) / len(low)
    high_latency = sum(row["average_latency_ms"] for row in high) / len(high)

    assert all(row["delivery_rate"] == 1.0 for row in high)
    assert high_miss > low_miss
    assert high_latency > low_latency


def test_burst_loss_model_is_deterministic_and_can_drop_runs():
    common = load_module("common.py")
    first = common.build_loss_model(0.4, seed=7, loss_model=common.LOSS_MODEL_BURST, burst_length=3)
    second = common.build_loss_model(0.4, seed=7, loss_model=common.LOSS_MODEL_BURST, burst_length=3)

    first_drops = [first.should_drop_data() for _ in range(30)]
    second_drops = [second.should_drop_data() for _ in range(30)]

    assert first_drops == second_drops
    assert any(a and b for a, b in zip(first_drops, first_drops[1:], strict=False))


def test_loss_experiment_supports_burst_model():
    run_trial = load_run_trial()
    row = run_trial(0.4, SecurityMode.HMAC, seed=3, loss_model="burst", burst_length=3)

    assert 0.0 <= row["true_final_loss_rate"] <= 1.0
    assert row["sent_packets"] > 0
    assert row["average_delivery_latency_ms"] >= 0.0


def test_traffic_mix_experiment_generates_rows():
    module = load_module("traffic_mix_experiment.py")
    output = Path("results/test_traffic_mix.csv")

    rows = module.run_experiment([0.25, 0.75], [0.2], 2, SecurityMode.HMAC, output)

    assert len(rows) == 2
    assert output.exists()
    assert rows[0]["r2_ratio"] == 0.25
    assert rows[1]["r2_ratio"] == 0.75
    assert all(0.0 <= row["arqp_final_loss_rate"] <= 1.0 for row in rows)


def test_update_readme_results_formats_summary_table():
    module = load_module("update_readme_results.py")
    rows = [
        {
            "drop_rate": "0.3",
            "arqp_final_loss_rate": "0.1675",
            "udp_final_loss_rate": "0.3225",
            "arqp_critical_delivery_rate": "0.9700",
            "udp_critical_delivery_rate": "0.6600",
            "arqp_overhead_ratio": "0.7950",
        }
    ]

    table = module.format_results_table(rows)
    ko_table = module.format_results_table(rows, language="ko")

    assert module.RESULTS_START in table
    assert "| 0.30 | 0.1675 | 0.3225 | 0.9700 | 0.6600 | 0.7950 |" in table
    assert module.RESULTS_START_KO in ko_table
    assert "ARQP-v2 최종 손실" in ko_table
