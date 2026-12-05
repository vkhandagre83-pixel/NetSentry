"""Acceptance expectations: which scenario must fire which rule.

The source of truth is `config/evaluation.yaml`. Only evaluation reads this file -
live detection never looks at it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..logging_setup import get_logger
from ..settings import load_yaml

log = get_logger("evaluation.expectations")

# The report is still produced if config/evaluation.yaml is missing/incomplete.
# Acceptance numbers from docs/evaluation_plan.md (baseline: 0 critical/high,
# low/medium <= 2; attack matrix: TP >= 8/9, median latency <= 15s).
DEFAULT_TARGETS: dict[str, float] = {
    "min_tp_rate": 0.89,
    "max_benign_high_alerts": 0,
    "max_benign_low_medium_alerts": 2,
    "max_median_latency_seconds": 15.0,
    "min_entity_accuracy": 0.9,
}


@dataclass(frozen=True, slots=True)
class ScenarioExpectation:
    """Ground truth for one scenario."""

    name: str
    expected_rules: tuple[str, ...] = ()
    expected_entity: str | None = None
    entity_type: str = "source_ip"
    process_attribution_required: bool = False
    note: str = ""

    @property
    def benign(self) -> bool:
        return not self.expected_rules


@dataclass(slots=True)
class EvaluationConfig:
    targets: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_TARGETS))
    scenarios: dict[str, ScenarioExpectation] = field(default_factory=dict)

    def expectation(self, scenario: str) -> ScenarioExpectation | None:
        return self.scenarios.get(str(scenario))

    def for_scenario(self, scenario: str) -> ScenarioExpectation:
        """Empty expectation for an unknown scenario (no expected rules)."""
        found = self.expectation(scenario)
        if found is not None:
            return found
        log.warning("Scenario '%s' is not in the evaluation config - scoring it without rules", scenario)
        return ScenarioExpectation(name=str(scenario))

    def target(self, name: str) -> float:
        return float(self.targets.get(name, DEFAULT_TARGETS.get(name, 0.0)))


def load_evaluation_config(path: str | Path | None = None) -> EvaluationConfig:
    """Load `config/evaluation.yaml` (or the given path)."""
    raw: Any
    if path is None:
        raw = load_yaml("evaluation.yaml")
    else:
        target = Path(path)
        if not target.exists():
            raise FileNotFoundError(f"evaluation config not found: {target}")
        with target.open("r", encoding="utf-8") as handle:
            raw = yaml.safe_load(handle) or {}

    if not isinstance(raw, dict) or not raw:
        raise ValueError("evaluation config is empty or invalid (a mapping is required)")

    targets = dict(DEFAULT_TARGETS)
    for key, value in (raw.get("targets") or {}).items():
        try:
            targets[str(key)] = float(value)
        except (TypeError, ValueError):
            log.warning("target '%s' has a non-numeric value: %r", key, value)

    scenarios: dict[str, ScenarioExpectation] = {}
    for name, spec in (raw.get("scenarios") or {}).items():
        spec = spec if isinstance(spec, dict) else {}
        rules = spec.get("expected") or []
        if isinstance(rules, str):
            rules = [rules]
        scenarios[str(name)] = ScenarioExpectation(
            name=str(name),
            expected_rules=tuple(str(rule) for rule in rules),
            expected_entity=(
                str(spec["expected_entity"]) if spec.get("expected_entity") else None
            ),
            entity_type=str(spec.get("entity_type") or "source_ip"),
            process_attribution_required=bool(spec.get("process_attribution_required", False)),
            note=str(spec.get("note") or ""),
        )

    return EvaluationConfig(targets=targets, scenarios=scenarios)
