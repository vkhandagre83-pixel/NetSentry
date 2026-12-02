"""Priority ranking (design page 4):

    Priority = 0.50*probability + 0.25*base_priority
             + 0.15*evidence_strength + 0.10*asset_sensitivity

Saare inputs 0-100 par normalise hote hain. Highest priority = primary risk.
"""

from __future__ import annotations

from typing import Any

from ..utils import clamp


class PriorityService:
    def __init__(self, forecasting_cfg: dict[str, Any] | None = None) -> None:
        cfg = forecasting_cfg or {}
        self.base_priority: dict[str, float] = {
            str(k): float(v) for k, v in (cfg.get("base_priority") or {}).items()
        }
        self.asset_scores: dict[str, float] = {
            str(k): float(v) for k, v in (cfg.get("asset_sensitivity_scores") or {}).items()
        }
        weights = cfg.get("priority_weights") or {}
        self.w_probability = float(weights.get("probability", 0.50))
        self.w_base = float(weights.get("base_priority", 0.25))
        self.w_evidence = float(weights.get("evidence_strength", 0.15))
        self.w_asset = float(weights.get("asset_sensitivity", 0.10))

    def base_for(self, risk_class: str) -> float:
        return clamp(self.base_priority.get(risk_class, 50.0))

    def asset_score(self, sensitivity: str) -> float:
        return clamp(self.asset_scores.get(str(sensitivity).lower(), 50.0))

    def compute(
        self,
        probability: float,
        risk_class: str,
        evidence_strength: float,
        asset_sensitivity: str = "medium",
    ) -> dict:
        probability_pct = clamp(float(probability) * 100.0)
        base = self.base_for(risk_class)
        evidence = clamp(float(evidence_strength))
        asset = self.asset_score(asset_sensitivity)

        score = (
            self.w_probability * probability_pct
            + self.w_base * base
            + self.w_evidence * evidence
            + self.w_asset * asset
        )
        return {
            "priority": round(clamp(score), 2),
            "inputs": {
                "probability": round(probability_pct, 2),
                "base_priority": round(base, 2),
                "evidence_strength": round(evidence, 2),
                "asset_sensitivity": round(asset, 2),
            },
            "weights": {
                "probability": self.w_probability,
                "base_priority": self.w_base,
                "evidence_strength": self.w_evidence,
                "asset_sensitivity": self.w_asset,
            },
        }
