"""Alerts: filterable list, evidence inspector, acknowledgement."""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

SRC = Path(__file__).resolve().parents[3]
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.dashboard import api_client, components  # noqa: E402

components.page_setup(
    "Alerts",
    "🚨",
    "Every rule hit and statistical anomaly, with its risk breakdown and evidence",
)
components.sidebar_footer()

summary = api_client.get("/api/alerts/summary")
if "error" not in summary:
    components.kpi_grid(
        [
            ("Total alerts", summary.get("total", 0), "All time", components.ACCENT, "archive"),
            ("Open", summary.get("open", 0), "Needs review", components.WARN, "bell"),
            (
                "Highest risk",
                f"{summary.get('highest_risk', 0):.1f}<span style='font-size:0.9rem;color:#8f9dbb'>/100</span>",
                "Max risk score",
                components.BAD,
                "target",
            ),
        ]
    )
    st.write("")

with components.panel("Filters", "narrow the list before you triage"):
    controls = st.columns([1, 1, 1.4, 0.8])
    severity = controls[0].selectbox("Severity", ["any", "critical", "high", "medium", "low"])
    status = controls[1].selectbox("Status", ["any", "open", "acknowledged"])
    min_risk = controls[2].slider("Minimum risk", 0, 100, 0, 5)
    limit = controls[3].number_input("Limit", 10, 500, 100, 10)

payload = api_client.alerts(
    limit=int(limit),
    severity=None if severity == "any" else severity,
    status=None if status == "any" else status,
)
if not components.api_guard(payload):
    st.stop()

rows = [row for row in payload.get("alerts", []) if row.get("risk_score", 0) >= min_risk]
shown = f"{len(rows)} alert(s) shown"
st.markdown(
    f"<p class='ns-foot'>{shown} · severity <strong>{severity}</strong> · status "
    f"<strong>{status}</strong> · risk ≥ {min_risk}</p>",
    unsafe_allow_html=True,
)

if not rows:
    st.success("No alerts match this filter. If capture is running, check the rules and anomaly score.")
    st.stop()

for alert in rows:
    accent = components.SEVERITY_COLORS.get(str(alert["severity"]).lower(), "#64748b")
    badge = components.severity_badge(alert["severity"])
    title = alert["title"]
    risk = float(alert["risk_score"])
    meta = (
        f"#{alert['id']} · {alert['rule_id']} · {alert['entity_type']} "
        f"<strong>{alert['entity_key']}</strong> · status {alert['status']}"
    )
    st.markdown(
        f"""
        <div class="ns-alert" style="--ns-alert-accent:{accent}">
          <div class="ns-alert-head">
            {badge}
            <p class="ns-alert-title">{title}</p>
            <span class="ns-risk">risk {risk:.1f}</span>
          </div>
          <div class="ns-alert-meta">{meta}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.expander("Evidence and triage", expanded=False):
        cols = st.columns(4)
        cols[0].metric("Risk", f"{alert['risk_score']:.1f}")
        cols[1].metric("Rule", f"{alert['rule_score']:.0f}")
        cols[2].metric("Anomaly", f"{alert['anomaly_score']:.0f}")
        cols[3].metric("Forecast", f"{alert['forecast_score']:.0f}")

        st.write(alert["explanation"])
        components.section("Evidence", "metadata only - no payload is stored")
        st.json(alert.get("evidence", {}), expanded=False)

        if alert["status"] == "open":
            if st.button("Acknowledge", key=f"ack-{alert['id']}", type="primary"):
                result = api_client.acknowledge(alert["id"])
                if "error" in result:
                    st.error(f"Acknowledge failed: {result['error']}")
                else:
                    st.success("Acknowledged.")
                    st.rerun()
