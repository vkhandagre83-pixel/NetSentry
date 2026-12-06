"""Reproducibility regression: same seeds => same dataset and same holdout metrics.

This test builds the whole dataset twice and verifies that the window
count, run split and holdout metrics stay identical. It catches the regression
where `hash()`-based seeds (which changed with PYTHONHASHSEED) or jitter made the
dataset non-deterministic.

The holdout metrics need a trained model (`models/horizon_risk_model.joblib`,
gitignored). Without a model that part is skipped, but dataset determinism is
still checked.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

from netsentry.forecasting.horizon_risk_model import HorizonRiskModel, vectorize
from netsentry.settings import PROJECT_ROOT, load_yaml
from training.build_sequences import build_dataset, split_by_run
from training.label_sequences import RISK_CLASSES
from training.metrics import binary_metrics, calibrated_cutoffs

MODELS_DIR = Path(PROJECT_ROOT) / "models"


@pytest.fixture(scope="module")
def two_builds():
    """Build the dataset twice (lab scenarios in memory, no pcap needed)."""
    first = build_dataset(verbose=False)
    second = build_dataset(verbose=False)
    return first, second


def _window_digest(windows) -> list[str]:
    return [window.to_json() for window in windows]


def test_dataset_build_repeats_exactly(two_builds) -> None:
    first, second = two_builds

    assert first, "the dataset is empty - check the generator config"
    assert len(first) == len(second)

    # Every window's serialized payload must match: features, labels,
    # next_event and timestamps are all deterministic (t0=0).
    assert _window_digest(first) == _window_digest(second)

    first_runs = sorted({window.run_id for window in first})
    second_runs = sorted({window.run_id for window in second})
    assert first_runs == second_runs

    (train_a, val_a, test_a), runs_a = split_by_run(first)
    (train_b, val_b, test_b), runs_b = split_by_run(second)
    assert runs_a == runs_b
    assert (len(train_a), len(val_a), len(test_a)) == (len(train_b), len(val_b), len(test_b))

    # Rebuilding the holdout must yield exactly the same runs.
    assert [window.run_id for window in test_a] == [window.run_id for window in test_b]


def _load_model() -> HorizonRiskModel:
    forecasting = load_yaml("forecasting.yaml")
    model_cfg = dict(forecasting.get("model_b") or {})
    model_cfg["classes"] = list(RISK_CLASSES)
    model_cfg.setdefault("horizon_seconds", (forecasting.get("dataset") or {}).get("horizon_seconds", 60))
    model = HorizonRiskModel(model_cfg)
    if not model.load(MODELS_DIR / "horizon_risk_model.joblib"):
        pytest.skip("models/horizon_risk_model.joblib is missing - this check runs after training")
    return model


def _holdout_metrics(windows, model) -> dict[str, dict]:
    (_train, _val, test), _runs = split_by_run(windows)
    cutoffs = calibrated_cutoffs(MODELS_DIR)
    results: dict[str, dict] = {}
    for name, clf in model.models.items():
        pairs = [(window.features, window.labels.get(name, -1)) for window in test]
        pairs = [(features, label) for features, label in pairs if label >= 0]
        if len(pairs) < 10:
            continue
        X = np.vstack([vectorize(features) for features, _ in pairs])
        y = np.array([label for _, label in pairs])
        if len(set(y.tolist())) < 2:
            continue
        cutoff = cutoffs.get(name, 0.7)
        results[name] = binary_metrics(y, clf.predict_proba(X)[:, 1], cutoff)
    return results


def test_holdout_metrics_are_reproducible(two_builds) -> None:
    first, second = two_builds
    model = _load_model()

    metrics_first = _holdout_metrics(first, model)
    metrics_second = _holdout_metrics(second, model)

    assert metrics_first, "no class was evaluated - check the holdout split"
    assert metrics_first == metrics_second

    # The JSON round-trip must match too (evaluation_report is built from it).
    assert json.dumps(metrics_first, sort_keys=True) == json.dumps(metrics_second, sort_keys=True)
