"""Shared metric computation for the training/evaluation CLIs.

This precision/recall/F1/FPR maths used to be copy-pasted into three files
(train_horizon_risk_models, calibrate_thresholds, evaluate_models). Now it lives in one place.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
from sklearn.metrics import precision_recall_fscore_support

from netsentry.forecasting.threshold_service import load_calibrated_thresholds


def binary_metrics(y_true, probabilities, cutoff: float) -> dict:
    """Binary precision/recall/F1/FPR at one cutoff. y_true: 0/1 array."""
    y = np.asarray(y_true, dtype=int)
    predictions = (np.asarray(probabilities, dtype=float) >= float(cutoff)).astype(int)
    precision, recall, f1, _ = precision_recall_fscore_support(
        y, predictions, average="binary", zero_division=0
    )
    negatives = int((y == 0).sum())
    fpr = float(((predictions == 1) & (y == 0)).sum() / negatives) if negatives else 0.0
    return {
        "cutoff": round(float(cutoff), 2),
        "precision": round(float(precision), 3),
        "recall": round(float(recall), 3),
        "f1": round(float(f1), 3),
        "fpr": round(fpr, 3),
        "samples": int(len(y)),
        "positives": int(y.sum()),
    }


def calibrated_cutoffs(models_dir: Path | str) -> dict[str, float]:
    """Per-class min_probability from models/thresholds.json."""
    return {
        name: float(values["min_probability"])
        for name, values in load_calibrated_thresholds(models_dir).items()
        if "min_probability" in values
    }
