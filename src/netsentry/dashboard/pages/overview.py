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

components.page_setup(
    "Live overview",
    "🛡️",
    "Real-time picture of capture, detection and risk on this host",
)
components.sidebar_footer()

payload = api_client.overview(minutes=15)
if not components.api_guard(payload):
    st.stop()

mode = payload.get("mode", "monitor-only")
capture = payload.get("capture", {}) or {}
flow_stats = payload.get("flow_stats", {}) or {}
alert_summary = payload.get("alert_summary", {}) or {}
detection = payload.get("detection", {}) or {}
anomaly = detection.get("anomaly", {}) or {}
queue = payload.get("queue", {}) or {}

top_left, top_right = st.columns([3, 2])
with top_left:
    components.mode_banner(mode)
with top_right:
    capture_live = int(capture.get("packets_per_second", 0) or 0) > 0
    state_color = "#22c55e" if capture_live else "#94a3b8"
    st.markdown(
        f'<div class="ns-pill" style="float:right">'
        f'<span class="ns-dot" style="background:{state_color}"></span>'
        f'{"Capture streaming" if capture_live else "Capture idle"}</div>',
        unsafe_allow_html=True,
    )

st.write("")

components.kpi_grid(
    [
        ("Packets captured", f"{capture.get('packets_seen', 0):,}", "Parsed this run"),
        ("Flows stored", f"{flow_stats.get('flows', 0):,}", "Last 15 minutes"),
        ("Open alerts", alert_summary.get("open", 0), "Status = open"),
        ("Highest risk", f"{alert_summary.get('highest_risk', 0):.0f}/100", "Max risk score"),
        ("Throughput", f"{capture.get('packets_per_second', 0):.1f} pkt/s", "Rolling 10s rate"),
    ],
    accent=components.SEVERITY_COLORS["high"]
    if int(alert_summary.get("highest_risk", 0) or 0) >= 70
    else components.ACCENT,
)

st.markdown(
    f"""
    <div class="ns-pill" style="margin-top:14px">
      <span class="ns-dot" style="background:{components.ACCENT}"></span>
      Interface <strong>{capture.get('interface', 'n/a')}</strong> ·
      anomaly model <strong>{anomaly.get('state', 'off')}</strong>
      ({anomaly.get('samples_buffered', 0)}/{anomaly.get('min_samples', 0)} samples) ·
      queue {queue.get('depth', 0)} · dropped {capture.get('queue_dropped', 0)}
    </div>
    """,
    unsafe_allow_html=True,
)

# The timeseries is always zero-filled, so a non-empty list does not mean traffic.
series = payload.get("flows_timeseries", []) or []
has_traffic = any(item.get("flows") for item in series)

left, right = st.columns(2)

with left:
    components.section("Traffic rate", "flows per minute, last 15 minutes")
    if has_traffic:
        figure = go.Figure(
            go.Bar(
                x=[item["label"] for item in series],
                y=[item["flows"] for item in series],
                name="flows",
                marker_color=components.ACCENT,
                marker_line_width=0,
            )
        )
        st.plotly_chart(components.style_figure(figure, 280), width="stretch")
    else:
        components.empty_state("No flows stored in the last 15 minutes. Is capture running?")

with right:
    components.section("Alerts by severity", "open + acknowledged")
    bands = alert_summary.get("by_severity", {}) or {}
    if any(bands.values()):
        figure = go.Figure(
            go.Bar(
                x=list(bands.keys()),
                y=list(bands.values()),
                marker_color=[components.SEVERITY_COLORS.get(k, "#64748b") for k in bands],
                marker_line_width=0,
            )
        )
        st.plotly_chart(components.style_figure(figure, 280), width="stretch")
    else:
        components.empty_state("No alerts. Rules and the anomaly model are both clean.")

components.section("Traffic volume", "bytes per minute, outbound vs inbound")
if has_traffic:
    figure = go.Figure()
    figure.add_trace(
        go.Scatter(
            x=[item["label"] for item in series],
            y=[item["bytes_out"] for item in series],
            mode="lines",
            name="bytes out",
            line=dict(color=components.SEVERITY_COLORS["high"], width=2, shape="spline"),
            fill="tozeroy",
            fillcolor="rgba(249, 115, 22, 0.16)",
        )
    )
    figure.add_trace(
        go.Scatter(
            x=[item["label"] for item in series],
            y=[item["bytes_in"] for item in series],
            mode="lines",
            name="bytes in",
            line=dict(color=components.SEVERITY_COLORS["low"], width=2, shape="spline"),
            fill="tozeroy",
            fillcolor="rgba(56, 189, 248, 0.14)",
        )
    )
    st.plotly_chart(components.style_figure(figure, 280), width="stretch")
else:
    components.empty_state("No traffic volume data yet.")

bottom_left, bottom_right = st.columns([3, 2])

with bottom_left:
    components.section("Top talkers", "last 15 minutes")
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
            width="stretch",
            hide_index=True,
        )
    else:
        components.empty_state("No talkers in this window.")

with bottom_right:
    components.section("Triggered rules", "most frequent")
    rules = payload.get("top_rules", []) or []
    if rules:
        st.dataframe(rules, width="stretch", hide_index=True)
    else:
        components.empty_state("No rule has triggered yet.")

st.divider()
st.caption(
    f"Mode `{mode}` · Database: {payload.get('database', {})} · "
    "Pipeline: capture → correlation → features → rules/anomaly → forecast → prevention → evaluation."
)
