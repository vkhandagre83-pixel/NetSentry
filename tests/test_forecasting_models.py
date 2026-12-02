from __future__ import annotations

import numpy as np
import pytest

from netsentry.correlation.sequence_builder import SequenceBuilder
from netsentry.features.feature_engine import FeatureEngine
from netsentry.forecasting.forecast_service import ForecastService
from netsentry.forecasting.horizon_risk_model import FEATURE_KEYS, HorizonRiskModel, vectorize


def test_vectorize_matches_feature_keys() -> None:
    vector = vectorize({"packets": 10, "dns_queries": 5})
    assert len(vector) == len(FEATURE_KEYS)
    assert vector[0] == pytest.approx(np.log1p(10))


def test_horizon_model_trains_predicts_and_reloads(tmp_path) -> None:
    cfg = {"classes": ["port_scanning"], "n_estimators": 20, "max_depth": 4, "min_samples_per_class": 10}
    rng = np.random.default_rng(0)
    X = rng.random((120, len(FEATURE_KEYS)))
    y = np.array([1] * 60 + [0] * 60)

    model = HorizonRiskModel(cfg)
    summary = model.fit(X, {"port_scanning": y})
    assert "port_scanning" in summary["trained_classes"]

    features = {"unique_dst_ports": 300, "syn_packets": 300}
    probabilities = model.predict(features)
    assert 0.0 <= probabilities["port_scanning"] <= 1.0

    path = model.save(tmp_path / "horizon.joblib")
    reloaded = HorizonRiskModel(cfg)
    assert reloaded.load(path)
    assert reloaded.predict(features)["port_scanning"] == pytest.approx(
        probabilities["port_scanning"], abs=0.01
    )


def test_model_skips_class_without_enough_positives() -> None:
    cfg = {"classes": ["dns_tunneling"], "n_estimators": 10, "min_samples_per_class": 50}
    X = np.random.default_rng(1).random((60, len(FEATURE_KEYS)))
    y = np.zeros(60, dtype=int)
    model = HorizonRiskModel(cfg)
    summary = model.fit(X, {"dns_tunneling": y})
    assert summary["trained_classes"] == []
    assert "dns_tunneling" in summary["skipped_classes"]


def test_forecast_service_reports_disabled_without_models(workdir) -> None:
    service = ForecastService(workdir, FeatureEngine(), SequenceBuilder())
    assert service.ready is False
    result = service.tick()
    assert result["enabled"] is False
    assert result["active"] == []
    assert service.active_probabilities("192.168.56.50") == {}
    assert service.status()["ready"] is False
