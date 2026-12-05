"""Forecasts: primary risk, active list, watchlist and model status."""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import streamlit as st

SRC = Path(__file__).resolve().parents[3]
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.dashboard import api_client, components  # noqa: E402

components.page_setup("Forecasts", "🔮")

payload = api_client.predictions()
if not components.api_guard(payload):
    st.stop()

if not payload.get("enabled", False):
    st.warning(payload.get("reason") or "The forecast models are not ready yet.")
    status = payload.get("status") or {}
    if status:
        st.json(status, expanded=False)
    # Show the training hint only when the models are actually missing. Before,
    # it always appeared - even in the "no forecast stored yet" case, which was
    # the wrong remediation.
    if not payload.get("models_ready", True):
        st.info(
            "To train the models:\n\n"
            "```\npython -m training.train_horizon_risk_models\n"
            "python -m training.train_next_event_model\n"
            "python -m training.calibrate_thresholds\n```"
        )
    st.stop()

horizon = payload.get("horizon_minutes", 10)
st.caption(
    f"{horizon}-minute horizon · generated {payload.get('generated_at')} · "
    f"{payload.get('entities_scored', 0)} entities scored"
)

primary = payload.get("primary_risk")
if primary:
    components.section("Primary risk", "highest-priority forecast")
    left, mid, right = st.columns(3)
    left.metric(primary["risk_class"].replace("_", " ").title(), f"{primary['probability'] * 100:.0f}%")
    mid.metric("Priority", f"{primary['priority']:.1f}/100")
    right.metric("Signals", f"{primary['signals']} / {primary['min_signals']}")

    st.markdown(
        f"**Entity:** `{primary['entity_key']}` · **asset:** {primary.get('asset_sensitivity')} · "
        f"**cutoff:** P ≥ {primary['min_probability'] * 100:.0f}% with {primary['min_signals']} signals"
    )

    next_event = primary.get("next_event") or {}
    if next_event.get("available"):
        top3 = " · ".join(
            f"{item['event']} {item['probability'] * 100:.0f}%" for item in next_event.get("top3", [])
        )
        st.caption(f"Model A next event: `{next_event['next_event']}` · {top3}")

    details = primary.get("signal_details") or []
    if details:
        st.dataframe(details, width="stretch", hide_index=True)
else:
    components.empty_state(
        "No high-risk forecast reached its threshold for the next 10 minutes. "
        "Existing detection alerts remain visible with their severity on the Alerts page."
    )


def _table(entries: list[dict]) -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "entity": entry["entity_key"],
                "risk class": entry["risk_class"].replace("_", " "),
                "probability": f"{entry['probability'] * 100:.0f}%",
                "cutoff": f"{entry['min_probability'] * 100:.0f}%",
                "signals": f"{entry['signals']}/{entry['min_signals']}",
                "priority": entry["priority"],
                "asset": entry.get("asset_sensitivity", ""),
            }
            for entry in entries
        ]
    )


active = payload.get("active", [])
watchlist = payload.get("watchlist", [])

components.section(f"Active risks ({len(active)})")
if active:
    st.dataframe(_table(active), width="stretch", hide_index=True)
else:
    components.empty_state("The active list is empty.")

components.section(f"Watchlist ({len(watchlist)})")
if watchlist:
    st.caption("The probability cutoff was met but supporting signals are low - monitoring continues.")
    st.dataframe(_table(watchlist), width="stretch", hide_index=True)
else:
    components.empty_state("The watchlist is empty.")

with st.expander("Model status and thresholds"):
    status = payload.get("status") or {}
    st.json(
        {
            "model_a": status.get("model_a") or payload.get("model_a"),
            "model_b": status.get("model_b") or payload.get("model_b"),
            "interval_seconds": status.get("interval_seconds"),
            "window_seconds": status.get("window_seconds"),
        },
        expanded=False,
    )
    thresholds = payload.get("thresholds") or {}
    if thresholds:
        st.dataframe(
            [
                {
                    "risk class": name.replace("_", " "),
                    "min probability": f"{cfg.get('min_probability', 0) * 100:.0f}%",
                    "min signals": cfg.get("min_signals", 0),
                }
                for name, cfg in thresholds.items()
            ],
            width="stretch",
            hide_index=True,
        )
