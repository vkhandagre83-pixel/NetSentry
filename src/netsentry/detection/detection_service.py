"""Detection service: har tick par rules + anomaly chalata hai aur AlertDraft deta hai.

Performance guard: sirf wahi entity evaluate hoti hai jisme us window mein naya
activity aaya ho (last_activity > last_evaluated).
"""

from __future__ import annotations

import threading
from typing import Any, Callable

from ..features.feature_engine import FeatureEngine
from ..logging_setup import get_logger
from ..risk.explanation_engine import build_alert_text
from ..risk.risk_engine import RiskEngine
from ..risk.severity_engine import SeverityEngine
from ..schemas import AlertDraft, FeatureSnapshot
from ..utils import now_ts
from .anomaly_detector import AnomalyDetector
from .evidence_builder import build_evidence
from .rule_engine import RuleEngine

log = get_logger("detection.service")

MAX_KEYS_PER_RULE_TICK = 300
ANOMALY_ALERT_THRESHOLD = 88.0
ANOMALY_COOLDOWN_SECONDS = 180

# Rule tag -> forecast risk class (risk formula ka forecast input)
TAG_TO_CLASS = {
    "port_scan": "port_scanning",
    "dns_tunneling": "dns_tunneling",
    "command_and_control": "c2_beaconing",
    "beaconing": "c2_beaconing",
    "exfiltration": "data_exfiltration",
    "lateral_movement": "lateral_movement",
    "credential_access": "credential_stuffing",
    "brute_force": "credential_stuffing",
}


class DetectionService:
    def __init__(
        self,
        feature_engine: FeatureEngine,
        rule_engine: RuleEngine,
        anomaly: AnomalyDetector,
        risk_engine: RiskEngine,
        severity_engine: SeverityEngine,
        on_alert: Callable[[list[AlertDraft]], None] | None = None,
        forecast_lookup: Callable[[str], dict[str, float]] | None = None,
    ) -> None:
        self.features = feature_engine
        self.rules = rule_engine
        self.anomaly = anomaly
        self.risk = risk_engine
        self.severity = severity_engine
        self.on_alert = on_alert
        self.forecast_lookup = forecast_lookup
        self._last_evaluated: dict[tuple[str, str], float] = {}
        self._last_anomaly_alert: dict[str, float] = {}
        self._lock = threading.Lock()
        self.ticks = 0
        self.total_evaluations = 0
        self.total_alerts = 0
        self.last_tick_ts = 0.0

    # ------------------------------------------------------------------ tick --
    def tick(self, max_alerts: int = 25) -> list[AlertDraft]:
        ts = now_ts()
        drafts: list[AlertDraft] = []
        alerted_entities: set[tuple[str, str]] = set()
        anomaly_ready = self.anomaly.is_ready

        for entity_type in self.rules.entity_types():
            for rule in self.rules.rules_for(entity_type):
                window = int(rule["window_seconds"])
                keys = self.features.keys(entity_type, active_within_seconds=window)
                if len(keys) > MAX_KEYS_PER_RULE_TICK:
                    keys = sorted(
                        keys, key=lambda k: self.features.last_activity(entity_type, k), reverse=True
                    )[:MAX_KEYS_PER_RULE_TICK]

                for key in keys:
                    cache_key = (f"{entity_type}:{window}", key)
                    last_activity = self.features.last_activity(entity_type, key)
                    if last_activity <= self._last_evaluated.get(cache_key, 0.0):
                        continue
                    self._last_evaluated[cache_key] = last_activity

                    snapshot = self.features.snapshot(entity_type, key, window)
                    if snapshot.event_count == 0:
                        continue
                    if entity_type == "process" and snapshot.features.get("bytes_out", 0.0) >= 1_000_000:
                        log.debug(
                            "process snapshot pid=%s window=%ss events=%s bytes_out=%.0f unique_dst=%s",
                            key,
                            window,
                            snapshot.event_count,
                            snapshot.features.get("bytes_out", 0.0),
                            snapshot.features.get("unique_dst_ips"),
                        )

                    self.anomaly.observe(snapshot.features)
                    anomaly_score = self.anomaly.score(snapshot.features) if anomaly_ready else None
                    self.total_evaluations += 1

                    for hit in self.rules.evaluate(snapshot, ts):
                        draft = self._build_draft(snapshot, hit, anomaly_score, ts)
                        drafts.append(draft)
                        alerted_entities.add((entity_type, key))
                        if len(drafts) >= max_alerts:
                            break
                    if len(drafts) >= max_alerts:
                        break
                if len(drafts) >= max_alerts:
                    break

        # --- anomaly-only alerts (jahan koi rule fire nahi hua) ---
        if len(drafts) < max_alerts and self.anomaly.cfg.enabled:
            for key in self.features.keys("source_ip", active_within_seconds=60):
                if ("source_ip", key) in alerted_entities:
                    continue
                last = self._last_anomaly_alert.get(key, 0.0)
                if ts - last < ANOMALY_COOLDOWN_SECONDS:
                    continue
                snapshot = self.features.snapshot("source_ip", key, 30)
                if snapshot.event_count < 5:
                    continue
                score = self.anomaly.score(snapshot.features)
                if score < ANOMALY_ALERT_THRESHOLD:
                    continue
                self._last_anomaly_alert[key] = ts
                drafts.append(self._build_anomaly_draft(snapshot, score, ts))
                if len(drafts) >= max_alerts:
                    break

        self.ticks += 1
        self.last_tick_ts = ts
        if drafts:
            self.total_alerts += len(drafts)
            log.info("%d alert(s) raise hue", len(drafts))
            if self.on_alert:
                try:
                    self.on_alert(drafts)
                except Exception as exc:  # pragma: no cover
                    log.error("alert sink fail: %s", exc)
        return drafts

    # ------------------------------------------------------------------ draft --
    def _forecast_score(self, snapshot: FeatureSnapshot, hit) -> float | None:
        """Active forecast probability (0-100) for this alert's risk class."""
        if self.forecast_lookup is None or snapshot.entity_type != "source_ip":
            return None
        try:
            probabilities = self.forecast_lookup(snapshot.entity_key) or {}
        except Exception:  # pragma: no cover
            return None
        if not probabilities:
            return None

        classes = {TAG_TO_CLASS[tag] for tag in (hit.tags or []) if tag in TAG_TO_CLASS}
        matching = [probabilities[name] for name in classes if name in probabilities]
        if not matching:
            return None
        return round(max(matching) * 100.0, 2)

    def _build_draft(
        self, snapshot: FeatureSnapshot, hit, anomaly_score: float | None, ts: float
    ) -> AlertDraft:
        risk = self.risk.compute(hit.score, anomaly_score, forecast_score=self._forecast_score(snapshot, hit))
        severity = self.severity.band(risk["risk_score"])
        process_name = (
            self.features.process_name_for(snapshot.entity_key)
            if snapshot.entity_type == "process"
            else None
        )
        title, explanation = build_alert_text(hit, snapshot, risk, severity, process_name)

        observations = self.features.observations(
            snapshot.entity_type, snapshot.entity_key, snapshot.window_seconds
        )
        evidence = build_evidence(
            snapshot,
            hit,
            observations,
            extra={
                "risk": risk,
                "process_name": process_name,
                "rule_id": hit.rule_id,
                "severity": severity,
                "anomaly_model_state": self.anomaly.status().get("state"),
            },
        )

        return AlertDraft(
            ts=ts,
            rule_id=hit.rule_id,
            rule_name=hit.rule_name,
            entity_type=snapshot.entity_type,
            entity_key=snapshot.entity_key,
            severity=severity,
            risk_score=risk["risk_score"],
            rule_score=risk["inputs"]["rule_score"],
            anomaly_score=risk["inputs"]["anomaly_score"],
            forecast_score=risk["inputs"]["forecast_score"] or 0.0,
            title=title,
            explanation=explanation,
            evidence=evidence,
            tags=hit.tags,
        )

    def _build_anomaly_draft(self, snapshot: FeatureSnapshot, score: float, ts: float) -> AlertDraft:
        risk = self.risk.compute(rule_score=0.0, anomaly_score=score, forecast_score=None)
        severity = self.severity.band(risk["risk_score"])
        title = f"Anomalous behaviour - source {snapshot.entity_key}"
        explanation = (
            f"Isolation Forest ne source {snapshot.entity_key} ka behaviour baseline se "
            f"kaafi alag paya (anomaly score {score:.1f}/100). Koi YAML rule trigger nahi hua, "
            f"isliye yeh statistical anomaly alert hai. Window {snapshot.window_seconds}s "
            f"mein {snapshot.event_count} events."
        )
        observations = self.features.observations("source_ip", snapshot.entity_key, snapshot.window_seconds)
        evidence = build_evidence(
            snapshot,
            hit=type(
                "AnomalyHit",
                (),
                {
                    "conditions_met": [],
                    "description": "Statistical deviation from learned baseline.",
                    "mitigation_hint": "Baseline profile aur process context verify karo.",
                },
            )(),
            observations=observations,
            extra={"risk": risk, "severity": severity, "detector": "isolation_forest"},
        )
        return AlertDraft(
            ts=ts,
            rule_id="NS-ANOM-001",
            rule_name="Statistical anomaly (Isolation Forest)",
            entity_type=snapshot.entity_type,
            entity_key=snapshot.entity_key,
            severity=severity,
            risk_score=risk["risk_score"],
            rule_score=0.0,
            anomaly_score=score,
            forecast_score=0.0,
            title=title,
            explanation=explanation,
            evidence=evidence,
            tags=["anomaly", "ml"],
        )

    # ----------------------------------------------------------------- status --
    def status(self) -> dict[str, Any]:
        return {
            "ticks": self.ticks,
            "evaluations": self.total_evaluations,
            "alerts": self.total_alerts,
            "last_tick": self.last_tick_ts,
            "tracked_entities": len(self._last_evaluated),
            "anomaly": self.anomaly.status(),
        }
