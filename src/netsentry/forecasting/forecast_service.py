"""Forecast service: har tick active source IPs ke liye horizon risks nikaalta hai.

Flow (design steps 08-12):
  1. active entities chuno (recent traffic wale source IPs)
  2. per entity features window snapshot
  3. Model B -> har risk class ki probability
  4. independent signals count (threshold service)
  5. effective thresholds -> active / watchlist / below
  6. priority ranking -> primary risk
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from ..features.feature_engine import FeatureEngine
from ..logging_setup import get_logger
from ..correlation.sequence_builder import SequenceBuilder
from ..storage.forecast_repository import ForecastRepository
from ..utils import ip_in_cidrs, iso_from_ts, now_ts
from .horizon_risk_model import HorizonRiskModel
from .next_event_model import NextEventModel
from .priority_service import PriorityService
from .threshold_service import ThresholdService

log = get_logger("forecasting.service")


class ForecastService:
    def __init__(
        self,
        settings,
        feature_engine: FeatureEngine,
        sequences: SequenceBuilder,
        repository: ForecastRepository | None = None,
    ) -> None:
        self.settings = settings
        cfg = settings.forecasting or {}
        service_cfg = cfg.get("service") or {}

        self.interval_seconds = float(service_cfg.get("interval_seconds", 20))
        self.window_seconds = int(service_cfg.get("window_seconds", 30))
        self.max_entities = int(service_cfg.get("max_entities", 25))
        self.min_events = int(service_cfg.get("min_events", 3))
        self.store_history = bool(service_cfg.get("store_history", True))
        self.horizon_minutes = int(cfg.get("horizon_minutes", 10))

        model_b_cfg = dict(cfg.get("model_b") or {})
        model_b_cfg.setdefault("horizon_seconds", cfg.get("horizon_seconds", 600))
        self.thresholds = ThresholdService(cfg)
        self.priority = PriorityService(cfg)
        self.model_b = HorizonRiskModel(model_b_cfg)
        self.model_a = NextEventModel(cfg.get("model_a") or {})

        self.features = feature_engine
        self.sequences = sequences
        self.repo = repository or ForecastRepository()
        self.models_dir: Path = settings.paths.models_dir
        self._lock = threading.Lock()
        self._active_probs: dict[str, dict[str, float]] = {}
        self.last_result: dict[str, Any] = self._empty_result("models load nahi hue")
        applied = self.thresholds.load_calibrated(self.models_dir)
        if applied:
            log.info("Calibrated thresholds load hue (%d classes)", applied)
        self.load_models()
        # models load hone ke baad stale "models load nahi hue" reason hata do;
        # pehla tick thread 20s baad chalta hai, tab tak API sach bole.
        self.last_result = self._empty_result(
            None if self.ready else "Forecast models trained nahi hain - training ke baad hi predictions aayengi."
        )

    # ------------------------------------------------------------------ setup --
    def load_models(self) -> dict:
        loaded_a = self.model_a.load(self.models_dir / "next_event_model.joblib")
        loaded_b = self.model_b.load(self.models_dir / "horizon_risk_model.joblib")
        if loaded_b:
            log.info(
                "Forecast models ready - Model B classes: %s",
                ", ".join(sorted(self.model_b.models)),
            )
        else:
            log.info("Forecast models missing - `python -m training.train_horizon_risk_models` chalao")
        return {"model_a": loaded_a, "model_b": loaded_b}

    @property
    def ready(self) -> bool:
        return bool(self.model_b.models)

    def _empty_result(self, reason: str | None) -> dict:
        return {
            "enabled": self.ready,
            "generated_at": iso_from_ts(now_ts()),
            "horizon_minutes": self.horizon_minutes,
            "reason": reason,
            "active": [],
            "watchlist": [],
            "primary_risk": None,
            "entities_scored": 0,
        }

    # ------------------------------------------------------------- sensitivity --
    def _sensitivity_for(self, ip: str) -> str:
        assets = (self.settings.assets or {}).get("assets") or []
        default = ((self.settings.assets or {}).get("default_profile") or {}).get("sensitivity", "medium")
        for asset in assets:
            cidr = asset.get("cidr")
            if cidr and ip_in_cidrs(ip, [cidr]):
                return str(asset.get("sensitivity", default))
        return str(default)

    # -------------------------------------------------------------------- tick --
    def tick(self, now: float | None = None, persist: bool | None = None) -> dict:
        if not self.ready:
            with self._lock:
                self.last_result = self._empty_result(
                    "Forecast models trained nahi hain - training ke baad hi predictions aayengi."
                )
            return self.last_result

        now = float(now if now is not None else now_ts())
        keys = self.features.keys("source_ip", active_within_seconds=120, now=now)
        keys.sort(key=lambda ip: self.features.last_activity("source_ip", ip), reverse=True)
        keys = keys[: self.max_entities]

        active: list[dict] = []
        watchlist: list[dict] = []
        active_probs: dict[str, dict[str, float]] = {}
        scored = 0

        for ip in keys:
            snapshot = self.features.snapshot("source_ip", ip, self.window_seconds, now=now)
            if snapshot.event_count < self.min_events:
                continue
            probabilities = self.model_b.predict(snapshot.features)
            if not probabilities:
                continue
            scored += 1

            sensitivity = self._sensitivity_for(ip)
            sequence = self.sequences.get("source_ip", ip)
            next_event = self.model_a.predict(sequence, snapshot.features) if self.model_a.model else None

            for risk_class, probability in probabilities.items():
                signal_count, signal_details = self.thresholds.count_signals(snapshot.features, risk_class)
                verdict = self.thresholds.classify(probability, signal_count, risk_class, sensitivity)
                if verdict["status"] == "below":
                    continue

                strength = self.thresholds.evidence_strength(snapshot.features, risk_class)
                ranking = self.priority.compute(probability, risk_class, strength, sensitivity)
                entry = {
                    "entity_type": "source_ip",
                    "entity_key": ip,
                    "risk_class": risk_class,
                    "probability": round(probability, 4),
                    "signals": signal_count,
                    "min_probability": verdict["min_probability"],
                    "min_signals": verdict["min_signals"],
                    "asset_sensitivity": sensitivity,
                    "status": verdict["status"],
                    "priority": ranking["priority"],
                    "priority_inputs": ranking["inputs"],
                    "evidence_strength": strength,
                    "signal_details": signal_details,
                    "window_seconds": self.window_seconds,
                    "events_in_window": snapshot.event_count,
                    "next_event": next_event,
                    "features": {
                        key: round(float(value), 3)
                        for key, value in snapshot.features.items()
                        if float(value or 0) != 0.0
                    },
                }

                if verdict["status"] == "active":
                    active.append(entry)
                    active_probs.setdefault(ip, {})[risk_class] = round(probability, 4)
                else:
                    watchlist.append(entry)

        active.sort(key=lambda item: item["priority"], reverse=True)
        watchlist.sort(key=lambda item: item["probability"], reverse=True)

        result = {
            "enabled": True,
            "generated_at": iso_from_ts(now),
            "horizon_minutes": self.horizon_minutes,
            "reason": None,
            "active": active[:20],
            "watchlist": watchlist[:20],
            "primary_risk": active[0] if active else None,
            "entities_scored": scored,
            "model_a": self.model_a.status(),
            "model_b": self.model_b.status(),
        }

        with self._lock:
            self.last_result = result
            self._active_probs = active_probs

        should_persist = self.store_history if persist is None else persist
        if should_persist:
            self._persist(result, now)
        return result

    def _persist(self, result: dict, ts: float) -> None:
        entries = list(result["active"]) + list(result["watchlist"])
        if not entries:
            return
        try:
            self.repo.add_entries(ts, entries, self.horizon_minutes)
        except Exception as exc:  # pragma: no cover
            log.debug("forecast persist fail: %s", exc)

    # -------------------------------------------------------------- accessors --
    def active_probabilities(self, entity_key: str) -> dict[str, float]:
        """Detection service isse risk formula ka forecast input leta hai."""
        with self._lock:
            return dict(self._active_probs.get(entity_key, {}))

    def result(self) -> dict:
        with self._lock:
            return self.last_result

    def status(self) -> dict:
        with self._lock:
            result = self.last_result
        return {
            "ready": self.ready,
            "interval_seconds": self.interval_seconds,
            "window_seconds": self.window_seconds,
            "horizon_minutes": self.horizon_minutes,
            "entities_scored": result.get("entities_scored", 0),
            "active": len(result.get("active", [])),
            "watchlist": len(result.get("watchlist", [])),
            "model_a": self.model_a.status(),
            "model_b": self.model_b.status(),
        }
