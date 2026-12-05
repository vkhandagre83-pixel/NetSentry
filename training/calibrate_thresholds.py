"""Calibrate per-class probability cutoffs on the validation split.

Output: models/thresholds.json -> loaded automatically by ForecastService.
Rule: maximise F1, but keep precision >= 0.5 (to avoid false positives).

    python -m training.calibrate_thresholds
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import numpy as np

from netsentry.forecasting.horizon_risk_model import HorizonRiskModel, vectorize
from netsentry.settings import PROJECT_ROOT, load_yaml
from training.metrics import binary_metrics

CANDIDATE_CUTOFFS = [round(0.30 + 0.05 * index, 2) for index in range(13)]  # 0.30 .. 0.90


def main() -> int:
    started = time.time()
    forecasting = load_yaml("forecasting.yaml")
    model_cfg = dict(forecasting.get("model_b") or {})

    model_path = Path(PROJECT_ROOT) / "models" / "horizon_risk_model.joblib"
    model = HorizonRiskModel(model_cfg)
    if not model.load(model_path):
        print(f"Model not found: {model_path}\nRun `python -m training.train_horizon_risk_models` first.")
        return 1

    from training.build_sequences import get_dataset, split_by_run

    windows = get_dataset()
    (_train, val, _test), _runs = split_by_run(windows)

    results: dict[str, dict] = {}
    print(f"\nCalibration on {len(val)} validation windows\n")
    print(f"  {'class':<22}{'cutoff':>8}{'prec':>8}{'rec':>8}{'f1':>8}{'fpr':>8}")

    for name, clf in model.models.items():
        pairs = [(window.features, window.labels.get(name, -1)) for window in val]
        pairs = [(features, label) for features, label in pairs if label >= 0]
        if len(pairs) < 20:
            continue
        X = np.vstack([vectorize(features) for features, _ in pairs])
        y = np.array([label for _, label in pairs])
        if len(set(y.tolist())) < 2:
            continue

        probabilities = clf.predict_proba(X)[:, 1]
        # Design floor: the calibrated cutoff must never drop below the configured
        # value, otherwise real traffic would be flooded with alerts.
        configured = float(
            ((forecasting.get("thresholds") or {}).get(name) or {}).get("min_probability", 0.5)
        )
        candidates = [value for value in CANDIDATE_CUTOFFS if value >= configured - 1e-9]
        if not candidates:
            candidates = [round(configured, 2)]

        best = None
        for cutoff in candidates:
            candidate = binary_metrics(y, probabilities, cutoff)
            if candidate["precision"] < 0.5:
                continue
            if best is None or candidate["f1"] > best["f1"]:
                best = candidate

        if best is None:
            print(f"  {name:<22}{'-':>8}{'-':>8}{'-':>8}{'-':>8}{'-':>8}  (precision 0.5 not reached)")
            continue

        results[name] = {
            "min_probability": best["cutoff"],
            "min_signals": int((forecasting.get("thresholds", {}).get(name) or {}).get("min_signals", 3)),
            "precision": best["precision"],
            "recall": best["recall"],
            "f1": best["f1"],
            "fpr": best["fpr"],
        }
        print(
            f"  {name:<22}{best['cutoff']:>8.2f}{best['precision']:>8.3f}"
            f"{best['recall']:>8.3f}{best['f1']:>8.3f}{best['fpr']:>8.3f}"
        )

    if not results:
        print("\nNo class was calibrated - more data (or variants) is needed.")
        return 1

    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "horizon_seconds": int(model_cfg.get("horizon_seconds", 60)),
        "thresholds": results,
        "note": "ForecastService applies these values on top of the config.",
    }
    target = Path(PROJECT_ROOT) / "models" / "thresholds.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)

    print(f"\nSaved: {target}")
    print(f"Done in {time.time() - started:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
