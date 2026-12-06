"""Forecasts: primary risk, active list, watchlist and model status."""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

SRC = Path(__file__).resolve().parents[3]
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.dashboard import api_client, components  # noqa: E402

components.page_setup(
    "Forecasts",
    "🔮",
    "Where the next 10 minutes are heading: Model A next event, Model B horizon risk",
)
components.sidebar_footer()


def _label(value) -> str:
    if isinstance(value, dict):
        for key in ("name", "path", "file", "status", "state"):
            if value.get(key):
                return str(value[key])
        return ", ".join(f"{k}={v}" for k, v in value.items() if not isinstance(v, (dict, list)))
    return str(value) if value not in (None, "") else "n/a"


def _records_table(rows: list[dict], numeric: tuple[int, ...] = ()) -> None:
    """Render a list of flat dicts as a card table (columns follow the first row)."""
    if not rows:
        return
    headers = [key.replace("_", " ") for key in rows[0].keys()]
    body = []
    for row in rows:
        body.append(
            [
                _label(value)
                for value in row.values()
            ]
        )
    components.table(headers, body, numeric=numeric)


payload = api_client.predictions()
if not components.api_guard(payload):
    st.stop()

if not payload.get("enabled", False):
    st.warning(payload.get("reason") or "The forecast models are not ready yet.")
    status = payload.get("status") or {}
    if status:
        with components.panel("Model status", "what the forecast service reported"):
            components.table(
                ["field", "value"],
                [[key.replace("_", " "), _label(value)] for key, value in status.items()],
                mono=(0,),
            )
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
primary = payload.get("primary_risk")
active = payload.get("active", []) or []
watchlist = payload.get("watchlist", []) or []

if primary:
    components.kpi_grid(
        [
            (
                "Top risk class",
                primary["risk_class"].replace("_", " ").title(),
                f"{horizon}-minute horizon",
                components.SEVERITY_COLORS["high"],
                "target",
            ),
            (
                "Probability",
                f"{primary['probability'] * 100:.0f}<span style='font-size:0.9rem;color:#8f9dbb'>%</span>",
                f"cutoff {primary['min_probability'] * 100:.0f}%",
                components.ACCENT,
                "activity",
            ),
            (
                "Priority",
                f"{primary['priority']:.1f}<span style='font-size:0.9rem;color:#8f9dbb'>/100</span>",
                "ranked across entities",
                "#a78bfa",
                "bolt",
            ),
            (
                "Signals",
                f"{primary['signals']}<span style='font-size:0.9rem;color:#8f9dbb'>/{primary['min_signals']}</span>",
                "corroborating signals",
                components.SEVERITY_COLORS["medium"],
                "layers",
            ),
        ]
    )
    st.write("")
else:
    components.kpi_grid(
        [
            ("Active risks", len(active), f"{horizon}-minute horizon", components.ACCENT, "target"),
            ("Watchlist", len(watchlist), "cutoff met, signals low", components.WARN, "layers"),
            ("Entities scored", payload.get("entities_scored", 0), "this forecast tick", "#22d3ee", "activity"),
        ]
    )
    st.write("")

components.section("Primary risk", "highest-priority forecast")
if primary:
    with components.panel(f"{primary['risk_class'].replace('_', ' ').title()} · {primary['entity_key']}"):
        st.markdown(
            f"**Entity** `{primary['entity_key']}` · **asset** {primary.get('asset_sensitivity')} · "
            f"**cutoff** P ≥ {primary['min_probability'] * 100:.0f}% with {primary['min_signals']} signals"
        )
        next_event = primary.get("next_event") or {}
        if next_event.get("available"):
            top3 = " · ".join(
                f"{item['event']} {item['probability'] * 100:.0f}%" for item in next_event.get("top3", [])
            )
            st.caption(f"Model A next event: `{next_event['next_event']}` · {top3}")
        details = primary.get("signal_details") or []
        if details:
            _records_table(details, numeric=())
else:
    components.empty_state(
        "No high-risk forecast reached its threshold for the next 10 minutes. "
        "Existing detection alerts remain visible with their severity on the Alerts page."
    )

left, right = st.columns(2)

with left:
    with components.panel(f"Active risks ({len(active)})", "cutoff met"):
        if active:
            components.table(
                ["entity", "risk class", "P", "cutoff", "signals", "priority", "asset"],
                [
                    [
                        entry["entity_key"],
                        entry["risk_class"].replace("_", " "),
                        f"{entry['probability'] * 100:.0f}%",
                        f"{entry['min_probability'] * 100:.0f}%",
                        f"{entry['signals']}/{entry['min_signals']}",
                        f"{entry['priority']:.1f}",
                        entry.get("asset_sensitivity", ""),
                    ]
                    for entry in active
                ],
                numeric=(2, 3, 4, 5),
                mono=(0,),
            )
        else:
            components.empty_state("The active list is empty.")

with right:
    with components.panel(f"Watchlist ({len(watchlist)})", "monitoring continues"):
        if watchlist:
            components.table(
                ["entity", "risk class", "P", "cutoff", "signals", "priority"],
                [
                    [
                        entry["entity_key"],
                        entry["risk_class"].replace("_", " "),
                        f"{entry['probability'] * 100:.0f}%",
                        f"{entry['min_probability'] * 100:.0f}%",
                        f"{entry['signals']}/{entry['min_signals']}",
                        f"{entry['priority']:.1f}",
                    ]
                    for entry in watchlist
                ],
                numeric=(2, 3, 4, 5),
                mono=(0,),
            )
        else:
            components.empty_state("The watchlist is empty.")

status = payload.get("status") or {}
with st.expander("Model status and thresholds"):
    components.table(
        ["field", "value"],
        [
            ["Model A (next event)", _label(status.get("model_a") or payload.get("model_a"))],
            ["Model B (horizon risk)", _label(status.get("model_b") or payload.get("model_b"))],
            ["Interval (s)", status.get("interval_seconds")],
            ["Window (s)", status.get("window_seconds")],
            ["Entities scored", payload.get("entities_scored", 0)],
        ],
        numeric=(1,),
    )
    thresholds = payload.get("thresholds") or {}
    if thresholds:
        st.caption("Per-class probability and signal cutoffs")
        components.table(
            ["risk class", "min probability", "min signals"],
            [
                [
                    name.replace("_", " "),
                    f"{cfg.get('min_probability', 0) * 100:.0f}%",
                    cfg.get("min_signals", 0),
                ]
                for name, cfg in thresholds.items()
            ],
            numeric=(1, 2),
        )
