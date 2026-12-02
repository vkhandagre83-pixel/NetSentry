from __future__ import annotations

import pytest

from netsentry.risk.risk_engine import RiskEngine
from netsentry.risk.severity_engine import SeverityEngine
from netsentry.settings import RiskSettings


def test_detection_only_formula() -> None:
    engine = RiskEngine(RiskSettings())
    result = engine.compute(rule_score=70, anomaly_score=40)
    # (4*70 + 3*40) / 7
    assert result["risk_score"] == pytest.approx(57.14, abs=0.01)
    assert result["path"] == "detection-only"
    assert result["inputs"]["forecast_score"] is None


def test_missing_anomaly_model_does_not_downgrade_score() -> None:
    """Warming-up model ka score 'absent' hai, 0 nahi - warna high rule medium ban jata hai."""
    engine = RiskEngine(RiskSettings())
    result = engine.compute(rule_score=70)
    assert result["risk_score"] == 70.0
    assert result["path"] == "rule-only"
    assert result["inputs"]["anomaly_score"] is None


def test_full_formula_with_forecast() -> None:
    engine = RiskEngine(RiskSettings())
    result = engine.compute(rule_score=70, anomaly_score=40, forecast_score=50)
    assert result["risk_score"] == pytest.approx(55.0, abs=0.01)
    assert result["path"] == "full"


def test_scores_are_clamped() -> None:
    engine = RiskEngine(RiskSettings())
    result = engine.compute(rule_score=500, anomaly_score=-20, forecast_score=250)
    assert 0 <= result["risk_score"] <= 100
    assert result["inputs"]["rule_score"] == 100
    assert result["inputs"]["anomaly_score"] == 0


def test_severity_bands() -> None:
    engine = SeverityEngine(RiskSettings())
    assert engine.band(0) == "low"
    assert engine.band(39.9) == "low"
    assert engine.band(40) == "medium"
    assert engine.band(69.9) == "medium"
    assert engine.band(70) == "high"
    assert engine.band(89.9) == "high"
    assert engine.band(90) == "critical"
    assert engine.band(100) == "critical"
