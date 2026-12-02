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
    st.warning(payload.get("reason") or "Forecast models abhi ready nahi hain.")
    status = payload.get("status") or {}
    if status:
        st.json(status, expanded=False)
    # Training hint sirf tab dikhao jab models sach me missing hain. Pehle ye
    # hamesha dikhta tha - "koi forecast store nahi hui" wale case me bhi,
    # jo galat remediation thi.
    if not payload.get("models_ready", True):
        st.info(
            "Models train karne ke liye:\n\n"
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
    st.subheader("Primary risk")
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
        st.dataframe(details, use_container_width=True, hide_index=True)
else:
    st.info(
        "Agle 10 minute ke liye koi high-risk forecast threshold tak nahi pahuncha. "
        "Existing detection alerts apni severity ke saath Alerts page par visible hain."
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

st.subheader(f"Active risks ({len(active)})")
if active:
    st.dataframe(_table(active), use_container_width=True, hide_index=True)
else:
    st.caption("Active list khaali hai.")

st.subheader(f"Watchlist ({len(watchlist)})")
if watchlist:
    st.caption("Probability cutoff meet hui, lekin supporting signals kam hain - monitoring jaari hai.")
    st.dataframe(_table(watchlist), use_container_width=True, hide_index=True)
else:
    st.caption("Watchlist khaali hai.")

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
            use_container_width=True,
            hide_index=True,
        )
