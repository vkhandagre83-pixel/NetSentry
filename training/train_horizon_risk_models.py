"""Train Model B (per-class horizon risk) from labelled lab windows.

    python -m training.train_horizon_risk_models
"""

from __future__ import annotations

import time
from pathlib import Path

import numpy as np

from netsentry.forecasting.horizon_risk_model import HorizonRiskModel, vectorize
from netsentry.settings import PROJECT_ROOT, load_yaml
from training.build_sequences import get_dataset, save_dataset, split_by_run
from training.label_sequences import RISK_CLASSES, label_matrix
from training.metrics import binary_metrics


def _metrics(model, windows) -> dict[str, dict]:
    results: dict[str, dict] = {}
    for name, clf in model.models.items():
        pairs = [(window.features, window.labels.get(name, -1)) for window in windows]
        pairs = [(features, label) for features, label in pairs if label >= 0]
        if not pairs:
            continue
        X = np.vstack([vectorize(features) for features, _ in pairs])
        y = np.array([label for _, label in pairs])
        if len(set(y.tolist())) < 2:
            continue
        results[name] = binary_metrics(y, clf.predict_proba(X)[:, 1], cutoff=0.5)
    return results


def main() -> int:
    started = time.time()
    forecasting = load_yaml("forecasting.yaml")
    model_cfg = dict(forecasting.get("model_b") or {})
    model_cfg.setdefault("horizon_seconds", (forecasting.get("dataset") or {}).get("horizon_seconds", 60))
    model_cfg["classes"] = list(RISK_CLASSES)

    print("Loading/building dataset ...")
    windows = get_dataset(reuse=False)  # authoritative rebuild
    save_dataset(windows)

    (train, val, test), (train_runs, val_runs, test_runs) = split_by_run(windows)
    print(f"\nRun-level split: train={len(train_runs)} runs/{len(train)} windows | "
          f"val={len(val_runs)}/{len(val)} | test={len(test_runs)}/{len(test)}")

    labels = label_matrix(train)
    X_train = np.vstack([vectorize(window.features) for window in train])

    model = HorizonRiskModel(model_cfg)
    summary = model.fit(X_train, labels)
    print(f"\nTrained classes: {summary['trained_classes']}")
    if summary["skipped_classes"]:
        print("Skipped:", summary["skipped_classes"])

    val_metrics = _metrics(model, val)
    print("\nValidation metrics (threshold 0.5):")
    print(f"  {'class':<22}{'prec':>7}{'rec':>7}{'f1':>7}{'fpr':>7}{'n':>7}{'pos':>6}")
    for name, metrics in val_metrics.items():
        print(
            f"  {name:<22}{metrics['precision']:>7.3f}{metrics['recall']:>7.3f}"
            f"{metrics['f1']:>7.3f}{metrics['fpr']:>7.3f}{metrics['samples']:>7}{metrics['positives']:>6}"
        )

    path = Path(PROJECT_ROOT) / "models" / "horizon_risk_model.joblib"
    model.save(path)
    print(f"\nSaved: {path}")
    print(f"Done in {time.time() - started:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
