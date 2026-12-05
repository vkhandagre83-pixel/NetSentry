"""Holdout evaluation of Model B (and Model A if present).

    python -m training.evaluate_models
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from netsentry.forecasting.horizon_risk_model import HorizonRiskModel, vectorize
from netsentry.settings import PROJECT_ROOT, load_yaml
from training.build_sequences import get_dataset, split_by_run
from training.label_sequences import RISK_CLASSES
from training.metrics import binary_metrics, calibrated_cutoffs

MODELS_DIR = Path(PROJECT_ROOT) / "models"


def main() -> int:
    forecasting = load_yaml("forecasting.yaml")
    model_cfg = dict(forecasting.get("model_b") or {})
    model_cfg["classes"] = list(RISK_CLASSES)

    model = HorizonRiskModel(model_cfg)
    if not model.load(MODELS_DIR / "horizon_risk_model.joblib"):
        print("Model not found. Run training first.")
        return 1

    windows = get_dataset()
    (_train, _val, test), (train_runs, val_runs, test_runs) = split_by_run(windows)
    if not test:
        print("The holdout split is empty - more runs are needed.")
        return 1

    cutoffs = calibrated_cutoffs(MODELS_DIR)
    print(f"\nHoldout evaluation: {len(test_runs)} unseen runs / {len(test)} windows")
    print(f"Unseen runs: {sorted(test_runs)}\n")
    print(f"  {'class':<22}{'cut':>6}{'prec':>8}{'rec':>8}{'f1':>8}{'fpr':>8}{'n':>7}{'pos':>6}")

    report: dict[str, dict] = {}
    for name, clf in model.models.items():
        pairs = [(window.features, window.labels.get(name, -1)) for window in test]
        pairs = [(features, label) for features, label in pairs if label >= 0]
        if len(pairs) < 10:
            continue
        X = np.vstack([vectorize(features) for features, _ in pairs])
        y = np.array([label for _, label in pairs])
        if len(set(y.tolist())) < 2:
            continue

        cutoff = cutoffs.get(
            name, float((forecasting.get("thresholds", {}).get(name) or {}).get("min_probability", 0.7))
        )
        metrics = binary_metrics(y, clf.predict_proba(X)[:, 1], cutoff)
        report[name] = metrics
        print(
            f"  {name:<22}{metrics['cutoff']:>6.2f}{metrics['precision']:>8.3f}"
            f"{metrics['recall']:>8.3f}{metrics['f1']:>8.3f}{metrics['fpr']:>8.3f}"
            f"{metrics['samples']:>7}{metrics['positives']:>6}"
        )

    if report:
        target = MODELS_DIR / "evaluation_report.json"
        with target.open("w", encoding="utf-8") as handle:
            json.dump(
                {
                    "test_runs": sorted(test_runs),
                    "train_runs": sorted(train_runs),
                    "val_runs": sorted(val_runs),
                    "metrics": report,
                },
                handle,
                indent=2,
            )
        print(f"\nSaved: {target}")

    print("\nNote: this is lab-generated traffic, so the numbers are only for relative comparison.")
    print("Real validation must be done with pcaps generated from Kali + live runs.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
