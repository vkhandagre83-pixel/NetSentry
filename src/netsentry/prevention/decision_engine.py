"""Decision engine: ek proposal se action, tier aur blockers nikaalta hai.

Yeh pure function jaisa hai - koi DB write, koi subprocess nahi. Isliye ise
tests mein seedha call kiya ja sakta hai.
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
                f"mode '{self.policy.mode}' mein koi prevention action allowed nahi hai "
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
            blockers.append("is risk class ke liye koi action map nahi hua")
        elif not self.policy.tier_allowed(action):
            # Soft mode mein hard-tier trigger aaya: silently downgrade mat karo,
            # lekin reversible mitigation bhi chhodo mat. Explicitly request kiya
            # gaya action kabhi downgrade nahi hota - woh refuse hota hai.
            fallback = None
            if requested_action is None and tier == "hard":
                fallback = self.policy.select_action(risk_class, "soft", entity_type)
            if fallback and self.policy.tier_allowed(fallback):
                rationale.append(
                    f"hard action '{action}' mode '{self.policy.mode}' mein allowed nahi - "
                    f"reversible fallback '{fallback}' chuna gaya"
                )
                action = fallback
            else:
                blockers.append(
                    f"action '{action}' mode '{self.policy.mode}' mein allowed nahi "
                    f"(allowed_in: {', '.join(self.policy.action_config(action).get('allowed_in') or [])})"
                )
        else:
            rationale.append(
                f"action '{action}' is mode mein allowed hai aur reversible="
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
                    f"process {entity_key} (pid {target_pid}) ko "
                    f"criticality '{self.policy.criticality_of(entity_key)}' mili"
                )
        elif action and entity_type not in ("source_ip", "process"):
            blockers.append(f"entity_type '{entity_type}' par action support nahi hai")

        reversible = self.policy.is_reversible(action) if action else False
        if action and not reversible and tier != "hard":
            blockers.append(
                "non-reversible action sirf hard tier (hard-containment) mein propose hota hai"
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
