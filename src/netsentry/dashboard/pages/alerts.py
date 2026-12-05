"""Alerts: filterable list, evidence inspector, acknowledgement."""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

SRC = Path(__file__).resolve().parents[3]
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.dashboard import api_client, components  # noqa: E402

components.page_setup("Alerts", "🚨")

controls = st.columns([1, 1, 1, 1])
severity = controls[0].selectbox("Severity", ["any", "critical", "high", "medium", "low"])
status = controls[1].selectbox("Status", ["any", "open", "acknowledged"])
min_risk = controls[2].slider("Min risk", 0, 100, 0, 5)
limit = controls[3].number_input("Limit", 10, 500, 100, 10)

payload = api_client.alerts(
    limit=int(limit),
    severity=None if severity == "any" else severity,
    status=None if status == "any" else status,
)
if not components.api_guard(payload):
    st.stop()

rows = [row for row in payload.get("alerts", []) if row.get("risk_score", 0) >= min_risk]
st.caption(f"{len(rows)} alert(s) · severity filter `{severity}`")

if not rows:
    st.success("No alerts match this filter. If capture is running, check the rules and anomaly score.")
    st.stop()

summary = api_client.get("/api/alerts/summary")
if "error" not in summary:
    components.kpi_grid(
        [
            ("Total alerts", summary.get("total", 0), "All time"),
            ("Open", summary.get("open", 0), "Needs review"),
            ("Highest risk", f"{summary.get('highest_risk', 0):.1f}/100", "Max risk score"),
        ]
    )

for alert in rows:
    header = (
        f"#{alert['id']} · {alert['title']} "
        f"| risk {alert['risk_score']:.1f} | {alert['severity'].upper()} | {alert['status']}"
    )
    with st.expander(header, expanded=False):
        cols = st.columns(4)
        cols[0].metric("Risk", f"{alert['risk_score']:.1f}")
        cols[1].metric("Rule", f"{alert['rule_score']:.0f}")
        cols[2].metric("Anomaly", f"{alert['anomaly_score']:.0f}")
        cols[3].metric("Forecast", f"{alert['forecast_score']:.0f}")

        st.markdown(components.severity_badge(alert["severity"]), unsafe_allow_html=True)
        st.write(alert["explanation"])

        evidence = alert.get("evidence", {})
        st.json(evidence, expanded=False)

        if alert["status"] == "open":
            if st.button("Acknowledge", key=f"ack-{alert['id']}"):
                result = api_client.acknowledge(alert["id"])
                if "error" in result:
                    st.error(f"Acknowledge failed: {result['error']}")
                else:
                    st.success("Acknowledged.")
                    st.rerun()
