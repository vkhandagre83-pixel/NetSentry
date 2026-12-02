from __future__ import annotations

import json

import pytest

from netsentry.forecasting.priority_service import PriorityService
from netsentry.forecasting.threshold_service import ThresholdService

CFG = {
    "thresholds": {
        "port_scanning": {"min_probability": 0.60, "min_signals": 2},
        "data_exfiltration": {"min_probability": 0.75, "min_signals": 3},
    },
    "asset_profiles": {
        "medium": {"probability_delta": 0.0},
        "high": {"probability_delta": -0.10},
    },
    "signals": {
        "port_scanning": [
            {"feature": "unique_dst_ports", "op": ">=", "value": 15},
            {"feature": "syn_ratio", "op": ">=", "value": 0.5},
            {"feature": "syn_packets", "op": ">=", "value": 15},
        ]
    },
    "base_priority": {"port_scanning": 65},
    "asset_sensitivity_scores": {"medium": 50, "high": 75},
    "priority_weights": {
        "probability": 0.50,
        "base_priority": 0.25,
        "evidence_strength": 0.15,
        "asset_sensitivity": 0.10,
    },
}


def test_high_value_asset_lowers_cutoff() -> None:
    service = ThresholdService(CFG)
    medium = service.resolve("port_scanning", "medium")
    high = service.resolve("port_scanning", "high")
    assert medium["min_probability"] == pytest.approx(0.60)
    assert high["min_probability"] == pytest.approx(0.50)


def test_classify_active_watchlist_below() -> None:
    service = ThresholdService(CFG)
    assert service.classify(0.72, 3, "port_scanning")["status"] == "active"
    assert service.classify(0.72, 1, "port_scanning")["status"] == "watchlist"
    assert service.classify(0.40, 3, "port_scanning")["status"] == "below"


def test_boundary_equality_is_active() -> None:
    service = ThresholdService(CFG)
    verdict = service.classify(0.60, 2, "port_scanning")
    assert verdict["status"] == "active"


def test_signal_counting_uses_features() -> None:
    service = ThresholdService(CFG)
    count, details = service.count_signals(
        {"unique_dst_ports": 40, "syn_ratio": 0.9, "syn_packets": 4}, "port_scanning"
    )
    assert count == 2
    assert len(details) == 3


def test_evidence_strength_normalised() -> None:
    service = ThresholdService(CFG)
    strength = service.evidence_strength(
        {"unique_dst_ports": 40, "syn_ratio": 0.9, "syn_packets": 40}, "port_scanning"
    )
    assert strength == pytest.approx(100.0)


def test_calibrated_thresholds_override_config(tmp_path) -> None:
    payload = {"thresholds": {"port_scanning": {"min_probability": 0.62, "min_signals": 2}}}
    (tmp_path / "thresholds.json").write_text(json.dumps(payload), encoding="utf-8")

    service = ThresholdService(CFG)
    assert service.load_calibrated(tmp_path) == 1
    resolved = service.resolve("port_scanning", "medium")
    assert resolved["min_probability"] == pytest.approx(0.62)
    assert resolved["min_signals"] == 2


def test_missing_calibration_keeps_config(tmp_path) -> None:
    service = ThresholdService(CFG)
    assert service.load_calibrated(tmp_path) == 0
    assert service.resolve("port_scanning", "medium")["min_probability"] == pytest.approx(0.60)


def test_priority_formula() -> None:
    service = PriorityService(CFG)
    ranking = service.compute(0.80, "port_scanning", evidence_strength=100, asset_sensitivity="medium")
    # 0.5*80 + 0.25*65 + 0.15*100 + 0.10*50 = 40 + 16.25 + 15 + 5
    assert ranking["priority"] == pytest.approx(76.25)
    assert ranking["inputs"]["probability"] == pytest.approx(80.0)


def test_priority_is_clamped() -> None:
    service = PriorityService(CFG)
    ranking = service.compute(5.0, "unknown_class", evidence_strength=500, asset_sensitivity="?")
    assert 0 <= ranking["priority"] <= 100
