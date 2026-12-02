"""Per-class effective thresholds, independent signals and active/watchlist status.

Design (page 3-4):
  active     -> P >= cutoff AND signals >= min_signals
  watchlist  -> P >= cutoff AND signals <  min_signals
  below      -> P <  cutoff
Asset sensitivity cutoff ko adjust karti hai (high-value asset = lower cutoff).
"""

from __future__ import annotations

import json
import operator
from pathlib import Path
from typing import Any

from ..utils import clamp

OPS = {
    ">": operator.gt,
    ">=": operator.ge,
    "<": operator.lt,
    "<=": operator.le,
    "==": operator.eq,
    "!=": operator.ne,
}


def load_calibrated_thresholds(models_dir: Path | str) -> dict[str, dict[str, float]]:
    """models/thresholds.json (calibrate_thresholds output) padho; missing ho to {}."""
    path = Path(models_dir) / "thresholds.json"
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    calibrated: dict[str, dict[str, float]] = {}
    for name, values in (data.get("thresholds") or {}).items():
        entry: dict[str, float] = {}
        if "min_probability" in values:
            entry["min_probability"] = float(values["min_probability"])
        if "min_signals" in values:
            entry["min_signals"] = int(values["min_signals"])
        if entry:
            calibrated[str(name)] = entry
    return calibrated


class ThresholdService:
    def __init__(self, forecasting_cfg: dict[str, Any] | None = None) -> None:
        cfg = forecasting_cfg or {}
        # Deep-ish copy: warna calibrated overrides global settings dict ko
        # mutate kar dete hain aur doosre pages/services me leak ho jaate hain.
        self.thresholds: dict[str, dict] = {
            name: dict(values or {}) for name, values in (cfg.get("thresholds") or {}).items()
        }
        self.asset_profiles: dict[str, dict] = {
            name: dict(values or {}) for name, values in (cfg.get("asset_profiles") or {}).items()
        }
        self.signals: dict[str, list[dict]] = {
            name: list(conditions or {}) for name, conditions in (cfg.get("signals") or {}).items()
        }

    def load_calibrated(self, models_dir: Path | str) -> int:
        """Calibrated cutoffs ko config ke upar apply karo. Returns applied count."""
        applied = 0
        for risk_class, values in load_calibrated_thresholds(models_dir).items():
            target = self.thresholds.setdefault(risk_class, {})
            target.update(values)
            applied += 1
        return applied

    # -------------------------------------------------------------- resolve --
    def resolve(self, risk_class: str, asset_sensitivity: str = "medium") -> dict:
        base = self.thresholds.get(risk_class) or {"min_probability": 0.70, "min_signals": 3}
        profile = self.asset_profiles.get(str(asset_sensitivity).lower()) or {}
        delta = float(profile.get("probability_delta", 0.0))
        cutoff = clamp(float(base.get("min_probability", 0.70)) + delta, 0.05, 0.99)
        return {
            "min_probability": round(cutoff, 3),
            "min_signals": int(base.get("min_signals", 3)),
            "asset_sensitivity": str(asset_sensitivity).lower(),
            "probability_delta": delta,
        }

    # -------------------------------------------------------------- signals --
    def signal_details(self, features: dict[str, float], risk_class: str) -> list[dict]:
        details: list[dict] = []
        for condition in self.signals.get(risk_class, []):
            feature = condition.get("feature")
            op = condition.get("op", ">=")
            threshold = float(condition.get("value", 0))
            actual = float(features.get(feature, 0.0) or 0.0)
            passed = OPS.get(op, operator.ge)(actual, threshold)
            details.append(
                {
                    "feature": feature,
                    "op": op,
                    "threshold": threshold,
                    "actual": round(actual, 3),
                    "met": bool(passed),
                }
            )
        return details

    def count_signals(self, features: dict[str, float], risk_class: str) -> tuple[int, list[dict]]:
        details = self.signal_details(features, risk_class)
        return sum(1 for item in details if item["met"]), details

    def total_signals(self, risk_class: str) -> int:
        return max(1, len(self.signals.get(risk_class, [])))

    def evidence_strength(self, features: dict[str, float], risk_class: str) -> float:
        """Normalised 0-100: kitne independent signals meet hue."""
        count, _ = self.count_signals(features, risk_class)
        return round(clamp((count / self.total_signals(risk_class)) * 100.0), 2)

    # --------------------------------------------------------------- status --
    def classify(
        self,
        probability: float,
        signals: int,
        risk_class: str,
        asset_sensitivity: str = "medium",
    ) -> dict:
        effective = self.resolve(risk_class, asset_sensitivity)
        probability = float(probability)
        if probability >= effective["min_probability"] and signals >= effective["min_signals"]:
            status = "active"
        elif probability >= effective["min_probability"]:
            status = "watchlist"
        else:
            status = "below"
        return {
            "status": status,
            **effective,
            "probability": round(probability, 4),
            "signals": int(signals),
        }
