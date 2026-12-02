"""Prevention / actions: Phase 3 status and the live policy that will gate it."""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import streamlit as st

SRC = Path(__file__).resolve().parents[3]
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.dashboard import api_client, components  # noqa: E402

components.page_setup("Response actions", "🛠️")

payload = api_client.actions()
if not components.api_guard(payload):
    st.stop()

components.mode_banner(payload.get("mode", "monitor-only"))
if not payload.get("enabled", False):
    st.warning(payload.get("reason", "Prevention engine abhi enabled nahi hai."))

policy = api_client.action_policy()
if "error" not in policy:
    st.subheader("Action reversibility")
    actions = policy.get("actions", {}) or {}
    if actions:
        st.dataframe(
            [
                {
                    "action": name,
                    "reversible": cfg.get("reversible"),
                    "impact": cfg.get("impact"),
                    "allowed in": ", ".join(cfg.get("allowed_in", [])),
                }
                for name, cfg in actions.items()
            ],
            use_container_width=True,
            hide_index=True,
        )

    st.subheader("Per-class prevention thresholds")
    thresholds = policy.get("thresholds", {}) or {}
    if thresholds:
        st.dataframe(
            [
                {
                    "risk class": name.replace("_", " "),
                    "soft": f"{cfg.get('soft', {}).get('min_probability', 0) * 100:.0f}% / "
                    f"{cfg.get('soft', {}).get('min_signals', 0)} signals",
                    "hard": f"{cfg.get('hard', {}).get('min_probability', 0) * 100:.0f}% / "
                    f"{cfg.get('hard', {}).get('min_signals', 0)} signals",
                }
                for name, cfg in thresholds.items()
            ],
            use_container_width=True,
            hide_index=True,
        )

    st.subheader("Allowlist (never touched)")
    st.json(policy.get("allowlist", {}), expanded=False)

st.info(
    "Phase 3 mein decision engine, approval queue, action executor, rollback aur "
    "audit trail aayenge. Tab tak koi firewall/process action execute nahi hota."
)
