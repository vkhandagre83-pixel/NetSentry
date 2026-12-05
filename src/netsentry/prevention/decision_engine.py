"""Decision engine: derives the action, tier and blockers from one proposal.

This behaves like a pure function - no DB write, no subprocess - so tests can
call it directly.
"""

from __future__ import annotations

from typing import Any

from .policy import PreventionPolicy


class DecisionEngine:
    def __init__(self, policy: PreventionPolicy) -> None:
        self.policy = policy

    def decide(
        self,
        *,
        entity_type: str,
        entity_key: str,
        risk_class: str,
        probability: float,
        signals: int,
        requested_action: str | None = None,
        target_pid: int | None = None,
    ) -> dict[str, Any]:
        rationale: list[str] = []
        blockers: list[str] = []

        if not self.policy.enabled:
            blockers.append(
                f"no prevention action is allowed in mode '{self.policy.mode}' "
                "(monitor-only)"
            )

        tier_info = self.policy.classify(risk_class, probability, signals)
        tier = tier_info.get("tier")
        if tier:
            rationale.append(str(tier_info["reason"]))
        else:
            blockers.append(str(tier_info["reason"]))

        action = requested_action or self.policy.select_action(risk_class, tier, entity_type)
        if action is None:
            blockers.append("no action is mapped for this risk class")
        elif not self.policy.tier_allowed(action):
            # A hard-tier trigger arrived in soft mode: do not downgrade silently,
            # but do not drop the reversible mitigation either. An explicitly
            # requested action is never downgraded - it is refused.
            fallback = None
            if requested_action is None and tier == "hard":
                fallback = self.policy.select_action(risk_class, "soft", entity_type)
            if fallback and self.policy.tier_allowed(fallback):
                rationale.append(
                    f"hard action '{action}' is not allowed in mode '{self.policy.mode}' - "
                    f"reversible fallback '{fallback}' was selected"
                )
                action = fallback
            else:
                blockers.append(
                    f"action '{action}' is not allowed in mode '{self.policy.mode}' "
                    f"(allowed_in: {', '.join(self.policy.action_config(action).get('allowed_in') or [])})"
                )
        else:
            rationale.append(
                f"action '{action}' is allowed in this mode and reversible="
                f"{str(self.policy.is_reversible(action)).lower()}"
            )

        if action and entity_type == "source_ip":
            blocker = self.policy.ip_blocker(entity_key)
            if blocker:
                blockers.append(blocker)
            else:
                rationale.append(f"target {entity_key} allowlist/safety checks pass")
        elif action and entity_type == "process":
            blocker = self.policy.process_blocker(entity_key, target_pid)
            if blocker:
                blockers.append(blocker)
            else:
                rationale.append(
                    f"process {entity_key} (pid {target_pid}) has "
                    f"criticality '{self.policy.criticality_of(entity_key)}'"
                )
        elif action and entity_type not in ("source_ip", "process"):
            blockers.append(f"actions are not supported for entity_type '{entity_type}'")

        reversible = self.policy.is_reversible(action) if action else False
        if action and not reversible and tier != "hard":
            blockers.append(
                "a non-reversible action is only proposed in the hard tier (hard-containment)"
            )

        return {
            "allowed": not blockers,
            "action": action if not blockers else None,
            "tier": tier,
            "requires_approval": self.policy.requires_approval,
            "reversible": reversible,
            "blockers": blockers,
            "rationale": rationale,
            "threshold": tier_info.get("threshold"),
        }
