"""Risk fusion (runtime flow doc, step 13).

    Risk = 0.40*rule + 0.30*anomaly + 0.30*forecast

If no forecast is available, the detection-only path:

    Risk = (4*rule + 3*anomaly) / 7            (same as normalised 0.4/0.3)

If the anomaly model is not trained yet (warming up), its score is treated as
**absent**, not `0`. Otherwise every high-severity rule would be downgraded by
mistake. The weights are normalised over the available inputs, so the documented
formulas are reproduced exactly.
"""

from __future__ import annotations

from ..utils import clamp


class RiskEngine:
    def __init__(self, risk_settings) -> None:
        self.cfg = risk_settings

    def compute(
        self,
        rule_score: float,
        anomaly_score: float | None = None,
        forecast_score: float | None = None,
    ) -> dict:
        rule = clamp(float(rule_score or 0.0))

        parts: list[tuple[str, float, float]] = [("rule", self.cfg.weight_rule, rule)]
        if anomaly_score is not None:
            parts.append(("anomaly", self.cfg.weight_anomaly, clamp(float(anomaly_score))))
        if forecast_score is not None:
            parts.append(("forecast", self.cfg.weight_forecast, clamp(float(forecast_score))))

        total_weight = sum(weight for _name, weight, _value in parts)
        if total_weight <= 0:
            score = rule
        else:
            score = sum(weight * value for _name, weight, value in parts) / total_weight

        if len(parts) == 3:
            path = "full"
        elif len(parts) == 2:
            path = "detection-only"
        else:
            path = "rule-only"

        return {
            "risk_score": round(clamp(score), 2),
            "path": path,
            "inputs": {
                "rule_score": round(rule, 2),
                "anomaly_score": None if anomaly_score is None else round(clamp(float(anomaly_score)), 2),
                "forecast_score": None if forecast_score is None else round(clamp(float(forecast_score)), 2),
            },
            "weights": {name: round(weight / total_weight, 4) if total_weight else 1.0 for name, weight, _ in parts},
        }
