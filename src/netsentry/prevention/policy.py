"""Prevention policy: mode gating, per-class thresholds, allowlist, reversibility.

Yeh module koi command execute nahi karta. Ye sirf decide karta hai ki koi action
is mode mein allowed hai ya nahi. Execution `executor.py` mein hai aur audit
`storage/action_repository.py` mein.

Safety rules jo code mein hard-coded hain (config se override nahi hoti):
  * loopback / multicast / unspecified / sensor ke apne IP par koi action nahi
  * allowlist processes (lsass.exe, services.exe, ...) par koi action nahi
  * non-reversible action (process_terminate) sirf hard tier mein
  * monitor-only mode mein kuch bhi allowed nahi
"""

from __future__ import annotations

import ipaddress
from typing import Any

MODE_MONITOR = "monitor-only"
MODE_SOFT = "soft-prevention"
MODE_HARD = "hard-containment"
MODES = (MODE_MONITOR, MODE_SOFT, MODE_HARD)

TIER_SOFT = "soft"
TIER_HARD = "hard"

# (risk class, tier) -> action. IP entities par soft tier rate limit lagata hai,
# hard tier source ko firewall par block karta hai.
SOFT_ACTION_FOR_CLASS = {
    "port_scanning": "rate_limit",
    "credential_stuffing": "rate_limit",
    "c2_beaconing": "rate_limit",
    "data_exfiltration": "rate_limit",
    "lateral_movement": "rate_limit",
    "dns_tunneling": "dns_block",
    "privilege_escalation": "process_suspend",
}

HARD_ACTION_FOR_CLASS = {
    "privilege_escalation": "process_terminate",
    "dns_tunneling": "firewall_block_ip",
}
HARD_DEFAULT_ACTION = "firewall_block_ip"

# Process entity par hard tier ka matlab terminate hai, IP par block.
PROCESS_SOFT_ACTION = "process_suspend"
PROCESS_HARD_ACTION = "process_terminate"


class PreventionPolicy:
    """`config/prevention_policy.yaml` ka typed wrapper."""

    def __init__(
        self,
        prevention_cfg: dict[str, Any] | None,
        mode: str = MODE_MONITOR,
        local_ips: set[str] | None = None,
    ) -> None:
        cfg = prevention_cfg or {}
        self.cfg = cfg
        self.mode = str(mode) if str(mode) in MODES else MODE_MONITOR
        self.defaults: dict[str, Any] = dict(cfg.get("defaults") or {})
        self.thresholds: dict[str, Any] = dict(cfg.get("thresholds") or {})
        self.actions: dict[str, Any] = dict(cfg.get("actions") or {})
        self.allowlist: dict[str, Any] = dict(cfg.get("allowlist") or {})
        self.criticality: dict[str, Any] = dict(cfg.get("process_criticality") or {})
        self.local_ips = {str(ip) for ip in (local_ips or set())}
        self.require_approval_modes = {
            str(item) for item in (self.defaults.get("require_approval_for_modes") or [])
        }

    # ------------------------------------------------------------------ modes --
    @property
    def enabled(self) -> bool:
        return self.mode in (MODE_SOFT, MODE_HARD)

    @property
    def requires_approval(self) -> bool:
        return self.mode in self.require_approval_modes

    def action_config(self, action: str | None) -> dict[str, Any]:
        if not action:
            return {}
        return dict(self.actions.get(action) or {})

    def is_reversible(self, action: str | None) -> bool:
        return bool(self.action_config(action).get("reversible", False))

    def tier_allowed(self, action: str | None) -> bool:
        """Action is mode mein allowed hai? (config `allowed_in`)"""
        allowed = self.action_config(action).get("allowed_in") or []
        return self.mode in {str(item) for item in allowed}

    # ------------------------------------------------------------- thresholds --
    def classify(self, risk_class: str, probability: float, signals: int) -> dict[str, Any]:
        """Probability + independent signals se soft/hard tier nikaalo.

        Hard pehle check hota hai: agar hard thresholds meet hue to escalation.
        """
        cfg = self.thresholds.get(risk_class)
        if not cfg:
            return {
                "tier": None,
                "threshold": None,
                "reason": f"'{risk_class}' ke liye prevention threshold config mein nahi hai",
            }

        p = max(0.0, min(1.0, float(probability or 0.0)))
        s = max(0, int(signals or 0))
        hard = dict(cfg.get("hard") or {})
        soft = dict(cfg.get("soft") or {})

        hard_p = float(hard.get("min_probability", 1.1))
        hard_s = int(hard.get("min_signals", 1_000_000))
        if p >= hard_p and s >= hard_s:
            return {
                "tier": TIER_HARD,
                "threshold": hard,
                "reason": (
                    f"hard tier met: P={p:.2f} >= {hard_p:.2f}, signals={s} >= {hard_s}"
                ),
            }

        soft_p = float(soft.get("min_probability", 1.1))
        soft_s = int(soft.get("min_signals", 1_000_000))
        if p >= soft_p and s >= soft_s:
            return {
                "tier": TIER_SOFT,
                "threshold": soft,
                "reason": (
                    f"soft tier met: P={p:.2f} >= {soft_p:.2f}, signals={s} >= {soft_s}"
                ),
            }

        return {
            "tier": None,
            "threshold": None,
            "reason": (
                f"thresholds meet nahi hue (P={p:.2f}, signals={s}; "
                f"soft needs {soft_p:.2f}/{soft_s}, hard needs {hard_p:.2f}/{hard_s})"
            ),
        }

    def select_action(self, risk_class: str, tier: str | None, entity_type: str) -> str | None:
        if tier is None:
            return None
        if entity_type == "process":
            return PROCESS_HARD_ACTION if tier == TIER_HARD else PROCESS_SOFT_ACTION
        if tier == TIER_HARD:
            return HARD_ACTION_FOR_CLASS.get(risk_class, HARD_DEFAULT_ACTION)
        return SOFT_ACTION_FOR_CLASS.get(risk_class, "rate_limit")

    # -------------------------------------------------------------- allowlist --
    def ip_blocker(self, ip: str | None) -> str | None:
        """Blocking reason, ya None agar IP par action allowed hai."""
        text = str(ip or "").strip()
        try:
            parsed = ipaddress.ip_address(text)
        except ValueError:
            return f"'{ip}' valid IP address nahi hai"

        allowed_ips = {str(item) for item in (self.allowlist.get("always_allowed_ips") or [])}
        if text in allowed_ips:
            return f"{text} allowlist mein hai - action nahi lagega"
        if parsed.is_loopback:
            return "loopback address par prevention action nahi lagta"
        if parsed.is_multicast or parsed.is_unspecified:
            return "multicast/unspecified address par prevention action nahi lagta"
        if text in self.local_ips:
            return "yeh sensor ka apna address hai - khud ko block nahi karte"
        return None

    def process_blocker(self, process_name: str | None, pid: int | None) -> str | None:
        name = str(process_name or "").strip()
        allowed = {str(item).lower() for item in (self.allowlist.get("processes") or [])}
        if name.lower() in allowed:
            return f"{name} allowlist mein hai - action nahi lagega"
        if not pid:
            return (
                "process action ke liye PID chahiye; yeh non-admin socket visibility mein "
                "missing ho sakta hai (elevated terminal chalao)"
            )
        return None

    def criticality_of(self, process_name: str | None) -> str:
        name = str(process_name or "").lower()
        for level, names in self.criticality.items():
            if name in {str(item).lower() for item in (names or [])}:
                return str(level)
        return "unknown"

    # ------------------------------------------------------------------ views --
    def as_payload(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "enabled": self.enabled,
            "requires_approval": self.requires_approval,
            "defaults": self.defaults,
            "thresholds": self.thresholds,
            "actions": self.actions,
            "allowlist": self.allowlist,
            "process_criticality": self.criticality,
        }
