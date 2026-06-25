import importlib.util
from pathlib import Path

from arqp import SecurityMode


def load_module(name: str):
    path = Path(__file__).resolve().parents[1] / "experiments" / name
    spec = importlib.util.spec_from_file_location("run_loss_experiment", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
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

    assert row["sent_data_packets"] > 0
    assert row["sent_control_packets"] > 0
    assert row["received_data_packets"] == row["expected_data_packets"]
    assert row["received_control_packets"] > 0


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
    assert row["true_final_loss_rate"] == 1 - (row["delivered_data_packets"] / row["expected_data_packets"])
    assert row["r2_true_final_loss_rate"] == 1 - row["r2_delivery_rate"]


def test_true_final_loss_rate_generally_increases_with_drop_rate():
    run_trial = load_run_trial()
    low_rows = [run_trial(0.3, SecurityMode.HMAC, seed=seed) for seed in range(20)]
    high_rows = [run_trial(0.8, SecurityMode.HMAC, seed=seed) for seed in range(20)]

    low_avg = sum(row["true_final_loss_rate"] for row in low_rows) / len(low_rows)
    high_avg = sum(row["true_final_loss_rate"] for row in high_rows) / len(high_rows)

    assert high_avg > low_avg
