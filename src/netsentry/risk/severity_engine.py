"""Severity bands: Low [0,40), Medium [40,70), High [70,90), Critical [90,100]."""

from __future__ import annotations

from ..utils import clamp


class SeverityEngine:
    def __init__(self, risk_settings) -> None:
        self.cfg = risk_settings

    def band(self, score: float) -> str:
        score = clamp(float(score or 0.0))
        if score < self.cfg.low_max:
            return "low"
        if score < self.cfg.medium_max:
            return "medium"
        if score < self.cfg.high_max:
            return "high"
        return "critical"

    def rank(self, severity: str) -> int:
        return {"low": 1, "medium": 2, "high": 3, "critical": 4}.get(str(severity).lower(), 0)

    def bands(self) -> list[dict]:
        return [
            {"severity": "low", "min": 0, "max": self.cfg.low_max},
            {"severity": "medium", "min": self.cfg.low_max, "max": self.cfg.medium_max},
            {"severity": "high", "min": self.cfg.medium_max, "max": self.cfg.high_max},
            {"severity": "critical", "min": self.cfg.high_max, "max": 100},
        ]
