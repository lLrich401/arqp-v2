from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_demo_module():
    spec = importlib.util.spec_from_file_location("contest_demo", ROOT / "contest_demo.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_committed_result_supports_contest_claim() -> None:
    demo = load_demo_module()
    evidence = demo.load_experiment_evidence(ROOT / "results" / "summary.csv")

    assert evidence.drop_rate == 0.3
    assert evidence.arqp_final_loss < evidence.udp_final_loss
    assert evidence.arqp_critical_delivery > evidence.udp_critical_delivery
    assert evidence.loss_reduction > 0.65


def test_live_evidence_requires_all_four_events() -> None:
    demo = load_demo_module()
    complete = demo.LiveEvidence(True, True, True, True)
    incomplete = demo.LiveEvidence(True, True, False, True)

    assert complete.passed
    assert not incomplete.passed


def test_first_matching_line_requires_every_needle() -> None:
    demo = load_demo_module()
    output = "drop-test seq=2\ndrop-test seq=3 reason=manual\n"

    assert demo.first_matching_line(output, "drop-test", "seq=3") == "drop-test seq=3 reason=manual"
    assert demo.first_matching_line(output, "recover-success") == "(log missing)"
