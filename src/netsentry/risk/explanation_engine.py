"""Explainable alert text: what happened, with which evidence, at what score."""

from __future__ import annotations

from ..schemas import FeatureSnapshot, RuleHit
from ..utils import fmt_duration


def _friendly_entity(snapshot: FeatureSnapshot, process_name: str | None) -> str:
    if snapshot.entity_type == "process":
        pid = snapshot.entity_key
        return f"process {process_name or '?'} (PID {pid})"
    if snapshot.entity_type == "source_ip":
        return f"source {snapshot.entity_key}"
    return f"destination {snapshot.entity_key}"


def build_alert_text(
    hit: RuleHit,
    snapshot: FeatureSnapshot,
    risk: dict,
    severity: str,
    process_name: str | None = None,
) -> tuple[str, str]:
    who = _friendly_entity(snapshot, process_name)
    title = f"{hit.rule_name} - {who}"

    condition_bits = []
    for cond in hit.conditions_met:
        if not cond.get("met", True):
            continue
        condition_bits.append(
            f"{cond['feature']} {cond['op']} {cond['threshold']:g} (observed {cond['actual']:g})"
        )

    lines = [
        f"{hit.rule_name} triggered on {who} with {snapshot.event_count} events in the "
        f"{fmt_duration(snapshot.window_seconds)} window.",
    ]
    if condition_bits:
        lines.append("Conditions: " + "; ".join(condition_bits) + ".")
    if hit.description:
        lines.append(hit.description)
    score_parts = [f"rule {risk['inputs']['rule_score']:g}"]
    if risk["inputs"].get("anomaly_score") is not None:
        score_parts.append(f"anomaly {risk['inputs']['anomaly_score']:g}")
    else:
        score_parts.append("anomaly model warming up")
    if risk["inputs"].get("forecast_score") is not None:
        score_parts.append(f"forecast {risk['inputs']['forecast_score']:g}")

    lines.append(
        f"Risk {risk['risk_score']:g}/100 ({severity}) - " + ", ".join(score_parts) + "."
    )
    if hit.mitigation_hint:
        lines.append(f"Suggested response: {hit.mitigation_hint}")
    lines.append("In monitor-only mode no action happens automatically.")

    return title, " ".join(lines)
