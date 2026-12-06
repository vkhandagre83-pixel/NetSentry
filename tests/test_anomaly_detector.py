from __future__ import annotations

import math
import random

from netsentry.detection.anomaly_detector import NUMERIC_FEATURE_KEYS, AnomalyDetector, vectorize
from netsentry.settings import AnomalySettings


def test_vectorize_is_stable_length() -> None:
    vector = vectorize({"packets": 10, "bytes": 500})
    assert len(vector) == len(NUMERIC_FEATURE_KEYS)
    assert vector[0] == math.log1p(10)


def test_unfitted_model_scores_zero(tmp_path) -> None:
    detector = AnomalyDetector(AnomalySettings(min_samples=1000), tmp_path)
    assert detector.score({"packets": 5}) == 0.0
    assert detector.status()["state"] == "warming_up"


def test_model_fits_and_scores_outlier(tmp_path) -> None:
    detector = AnomalyDetector(
        AnomalySettings(min_samples=40, retrain_interval_seconds=0, n_estimators=40),
        tmp_path,
    )
    rng = random.Random(7)
    for _ in range(80):
        detector.observe(
            {
                "packets": rng.randint(5, 15),
                "bytes": rng.randint(400, 900),
                "unique_dst_ports": rng.randint(1, 3),
                "syn_packets": rng.randint(1, 3),
                "syn_ratio": 0.2,
                "connections": rng.randint(1, 3),
            }
        )

    assert detector.maybe_fit(force=True)
    status = detector.status()
    assert status["state"] == "ready"

    normal = detector.score({"packets": 10, "bytes": 600, "unique_dst_ports": 2, "connections": 2})
    outlier = detector.score(
        {"packets": 4000, "bytes": 900000, "unique_dst_ports": 300, "syn_packets": 4000, "syn_ratio": 1.0, "connections": 300}
    )
    assert 0 <= normal <= 100
    assert 0 <= outlier <= 100
    assert outlier > normal


def test_loaded_model_stays_ready_while_the_buffer_is_short(tmp_path) -> None:
    """A restart must not report "warming_up" while the saved model is scoring."""
    settings = AnomalySettings(min_samples=20, retrain_interval_seconds=0, n_estimators=20)
    first = AnomalyDetector(settings, tmp_path)
    for _ in range(40):
        first.observe({"packets": 8, "bytes": 500, "unique_dst_ports": 2})
    assert first.maybe_fit(force=True)

    second = AnomalyDetector(settings, tmp_path)
    assert second.status()["state"] == "ready"
    second.observe({"packets": 5})  # 1/20 buffered in this process
    assert second.maybe_fit() is False
    assert second.status()["state"] == "ready"


def test_model_persists_and_reloads(tmp_path) -> None:
    settings = AnomalySettings(min_samples=20, retrain_interval_seconds=0, n_estimators=20)
    first = AnomalyDetector(settings, tmp_path)
    for _ in range(40):
        first.observe({"packets": 8, "bytes": 500, "unique_dst_ports": 2})
    assert first.maybe_fit(force=True)

    second = AnomalyDetector(settings, tmp_path)
    assert second.status()["state"] == "ready"
    assert second.status()["trained_samples"] > 0
