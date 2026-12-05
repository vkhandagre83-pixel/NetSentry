"""YAML rule engine.

Rule format (config/detection_rules.yaml):
    id, name, entity, window_seconds, min_events, logic (all|any),
    severity_hint, cooldown_seconds, tags, conditions[{feature, op, value}]

Score model: severity base + margin bonus (how far the threshold was crossed).
"""

from __future__ import annotations

import operator
from typing import Any

from ..logging_setup import get_logger
from ..schemas import FeatureSnapshot, RuleHit
from ..utils import clamp, now_ts

log = get_logger("detection.rules")

SEVERITY_SCORES = {"low": 30.0, "medium": 50.0, "high": 70.0, "critical": 92.0}

OPS = {
    ">": operator.gt,
    ">=": operator.ge,
    "<": operator.lt,
    "<=": operator.le,
    "==": operator.eq,
    "!=": operator.ne,
}

VALID_ENTITIES = {"source_ip", "destination_ip", "process"}


class RuleEngine:
    MAX_TRACKED_COOLDOWNS = 5000

    def __init__(self, config: dict[str, Any], default_cooldown_seconds: int = 60) -> None:
        self.default_cooldown = int(default_cooldown_seconds)
        self.rules: list[dict[str, Any]] = []
        self._last_fired: dict[tuple[str, str], float] = {}
        self._load(config)

    # ------------------------------------------------------------------ load --
    def _load(self, config: dict[str, Any]) -> list[dict[str, Any]]:
        rules = config.get("rules") or []
        valid: list[dict[str, Any]] = []
        for rule in rules:
            try:
                self._validate(rule)
                valid.append(rule)
            except ValueError as exc:
                log.warning("Rule skip (%s): %s", rule.get("id", "?"), exc)
        self.rules = valid
        log.info("%d detection rules loaded", len(valid))
        return valid

    @staticmethod
    def _validate(rule: dict[str, Any]) -> None:
        for field in ("id", "name", "entity", "window_seconds", "conditions"):
            if field not in rule:
                raise ValueError(f"missing field '{field}'")
        if rule["entity"] not in VALID_ENTITIES:
            raise ValueError(f"invalid entity '{rule['entity']}'")
        if rule.get("logic", "all") not in ("all", "any"):
            raise ValueError("logic can only be 'all' or 'any'")
        for cond in rule["conditions"]:
            if cond.get("op") not in OPS:
                raise ValueError(f"invalid op '{cond.get('op')}'")
            if "feature" not in cond or "value" not in cond:
                raise ValueError("a condition needs a feature and a value")

    # -------------------------------------------------------------- queries ---
    def rules_for(self, entity_type: str) -> list[dict[str, Any]]:
        return [r for r in self.rules if r["entity"] == entity_type]

    def entity_types(self) -> list[str]:
        return sorted({r["entity"] for r in self.rules})

    # ------------------------------------------------------------- evaluate ---
    def evaluate(self, snapshot: FeatureSnapshot, ts: float | None = None) -> list[RuleHit]:
        ts = ts or now_ts()
        hits: list[RuleHit] = []
        if snapshot.event_count == 0:
            return hits

        for rule in self.rules_for(snapshot.entity_type):
            if rule["window_seconds"] != snapshot.window_seconds:
                continue
            if snapshot.event_count < int(rule.get("min_events", 1)):
                continue

            fired, met, ratio = self._check(rule, snapshot.features)
            if not fired:
                continue

            cooldown = float(rule.get("cooldown_seconds", self.default_cooldown))
            key = (rule["id"], snapshot.entity_key)
            last = self._last_fired.get(key, 0.0)
            if ts - last < cooldown:
                continue
            self._remember_fire(key, ts)

            base = SEVERITY_SCORES.get(str(rule.get("severity_hint", "medium")).lower(), 50.0)
            bonus = clamp((ratio - 1.0) * 15.0, 0.0, 12.0)
            hits.append(
                RuleHit(
                    rule_id=rule["id"],
                    rule_name=rule["name"],
                    entity_type=snapshot.entity_type,
                    entity_key=snapshot.entity_key,
                    severity_hint=str(rule.get("severity_hint", "medium")).lower(),
                    tags=list(rule.get("tags") or []),
                    conditions_met=met,
                    window_seconds=int(rule["window_seconds"]),
                    description=str(rule.get("description", "")).strip(),
                    mitigation_hint=str(rule.get("mitigation_hint", "")).strip(),
                    score=round(clamp(base + bonus), 2),
                )
            )
        return hits

    def _check(self, rule: dict[str, Any], features: dict[str, float]) -> tuple[bool, list[dict], float]:
        met: list[dict] = []
        ratios: list[float] = []
        logic = rule.get("logic", "all")

        for cond in rule["conditions"]:
            feature = cond["feature"]
            threshold = float(cond["value"])
            actual = float(features.get(feature, 0.0) or 0.0)
            op = cond["op"]
            ok = OPS[op](actual, threshold)
            met.append({"feature": feature, "op": op, "threshold": threshold, "actual": actual, "met": ok})
            ratios.append(self._ratio(op, actual, threshold))

        if logic == "all":
            fired = all(item["met"] for item in met)
        else:
            fired = any(item["met"] for item in met)

        return fired, met, (min(ratios) if ratios else 1.0)

    @staticmethod
    def _ratio(op: str, actual: float, threshold: float) -> float:
        """How far the threshold was crossed (>=1 means crossed)."""
        if op in (">", ">="):
            if threshold <= 0:
                return 3.0 if actual > 0 else 0.0
            return actual / threshold
        if op in ("<", "<="):
            if actual <= 0:
                return 3.0
            return threshold / actual
        return 2.0 if OPS[op](actual, threshold) else 0.0

    def _remember_fire(self, key: tuple[str, str], ts: float) -> None:
        """Keep the cooldown map bounded - otherwise every new entity key is added."""
        self._last_fired[key] = ts
        overflow = len(self._last_fired) - self.MAX_TRACKED_COOLDOWNS
        if overflow <= 0:
            return
        for old_key, _ in sorted(self._last_fired.items(), key=lambda kv: kv[1])[:overflow]:
            self._last_fired.pop(old_key, None)

    def reset_cooldowns(self) -> None:
        self._last_fired.clear()

    def stats(self) -> dict[str, Any]:
        return {
            "rules": len(self.rules),
            "entity_types": self.entity_types(),
            "tracks": len(self._last_fired),
        }
