"""Live overview (dashboard home)."""

from __future__ import annotations

import sys
from pathlib import Path

import plotly.graph_objects as go
import streamlit as st

SRC = Path(__file__).resolve().parents[3]
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.dashboard import api_client, components  # noqa: E402
from netsentry.utils import human_bytes  # noqa: E402

components.page_setup("Live overview")
components.sidebar_footer()

payload = api_client.overview(minutes=15)
if not components.api_guard(payload):
    st.stop()

mode = payload.get("mode", "monitor-only")
components.mode_banner(mode)

capture = payload.get("capture", {}) or {}
flow_stats = payload.get("flow_stats", {}) or {}
alert_summary = payload.get("alert_summary", {}) or {}
detection = payload.get("detection", {}) or {}
anomaly = detection.get("anomaly", {}) or {}

components.metric_row(
    [
        ("Packets captured", f"{capture.get('packets_seen', 0):,}", "Is run mein parsed packets"),
        ("Flows stored", f"{flow_stats.get('flows', 0):,}", "Last 15 minutes"),
        ("Open alerts", alert_summary.get("open", 0), "Status = open"),
        ("Highest risk", f"{alert_summary.get('highest_risk', 0):.0f}/100", "Max risk score"),
        ("Packets/sec", f"{capture.get('packets_per_second', 0):.1f}", "Rolling 10s rate"),
    ]
)

st.caption(
    f"Interface: `{capture.get('interface', 'n/a')}` · "
    f"Anomaly model: `{anomaly.get('state', 'off')}` "
    f"({anomaly.get('samples_buffered', 0)}/{anomaly.get('min_samples', 0)} samples) · "
    f"Queue: {payload.get('queue', {}).get('depth', 0)} · dropped {capture.get('queue_dropped', 0)}"
)

# Timeseries hamesha poori window ke buckets deta hai (zero-filled), isliye
# "series hai" ka matlab "data hai" nahi hota. Pehle khaali axes wale chart
# ban jaate the; ab zero traffic par saaf message aata hai.
series = payload.get("flows_timeseries", []) or []
has_traffic = any(item.get("flows") for item in series)

left, right = st.columns(2)

with left:
    st.subheader("Flows per minute")
    if has_traffic:
        figure = go.Figure()
        figure.add_trace(
            go.Bar(x=[item["label"] for item in series], y=[item["flows"] for item in series], name="flows")
        )
        figure.update_layout(height=280, margin=dict(l=10, r=10, t=10, b=10))
        st.plotly_chart(figure, use_container_width=True)
    else:
        st.info("Last 15 minutes mein koi flow store nahi hua. Capture chalu hai?")

with right:
    st.subheader("Alerts by severity")
    bands = alert_summary.get("by_severity", {}) or {}
    if any(bands.values()):
        figure = go.Figure(
            data=[
                go.Bar(
                    x=list(bands.keys()),
                    y=list(bands.values()),
                    marker_color=[components.SEVERITY_COLORS.get(k, "#4a5568") for k in bands.keys()],
                )
            ]
        )
        figure.update_layout(height=280, margin=dict(l=10, r=10, t=10, b=10))
        st.plotly_chart(figure, use_container_width=True)
    else:
        st.success("Koi alert nahi. Rules aur anomaly dono clean hain.")

st.subheader("Traffic volume")
if has_traffic:
    figure = go.Figure()
    figure.add_trace(
        go.Scatter(
            x=[item["label"] for item in series],
            y=[item["bytes_out"] for item in series],
            mode="lines+markers",
            name="bytes out",
        )
    )
    figure.add_trace(
        go.Scatter(
            x=[item["label"] for item in series],
            y=[item["bytes_in"] for item in series],
            mode="lines+markers",
            name="bytes in",
        )
    )
    figure.update_layout(height=280, margin=dict(l=10, r=10, t=10, b=10))
    st.plotly_chart(figure, use_container_width=True)
else:
    st.info("Traffic volume ke liye abhi data nahi hai.")

bottom_left, bottom_right = st.columns(2)

with bottom_left:
    st.subheader("Top talkers (15m)")
    talkers = payload.get("top_talkers", []) or []
    if talkers:
        st.dataframe(
            [
                {
                    "source": item["src_ip"],
                    "flows": item["flows"],
                    "out": human_bytes(item["bytes_out"]),
                    "in": human_bytes(item["bytes_in"]),
                }
                for item in talkers
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.caption("Data nahi hai.")

with bottom_right:
    st.subheader("Triggered rules")
    rules = payload.get("top_rules", []) or []
    if rules:
        st.dataframe(rules, use_container_width=True, hide_index=True)
    else:
        st.caption("Abhi tak koi rule trigger nahi hua.")

st.divider()
st.caption(
    f"Mode `{mode}` · Database: {payload.get('database', {})} · "
    "Phase 1 = capture, correlation, features, rules, anomaly, alerts, API, dashboard."
)
