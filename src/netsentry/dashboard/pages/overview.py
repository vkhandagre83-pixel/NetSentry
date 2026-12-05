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

highest_risk = float(alert_summary.get("highest_risk", 0) or 0)
open_alerts = int(alert_summary.get("open", 0) or 0)
risk_color = (
    components.SEVERITY_COLORS["critical"]
    if highest_risk >= 80
    else components.SEVERITY_COLORS["high"]
    if highest_risk >= 60
    else components.GOOD
)

capture_live = int(capture.get("packets_per_second", 0) or 0) > 0
model_state = str(anomaly.get("state", "off"))
model_color = components.GOOD if model_state == "ready" else components.WARN

left, right = st.columns([3, 2], vertical_alignment="center")
with left:
    components.mode_banner(mode)
with right:
    components.chips(
        [
            ("Capture", "streaming" if capture_live else "idle", components.GOOD if capture_live else "#64748b"),
            ("Model", model_state.replace("_", " "), model_color),
            ("Queue", f"{queue.get('depth', 0)} · dropped {capture.get('queue_dropped', 0)}", "#64748b"),
        ]
    )

st.write("")

components.kpi_grid(
    [
        ("Packets captured", f"{capture.get('packets_seen', 0):,}", "Parsed this run", components.ACCENT, "activity"),
        ("Flows stored", f"{flow_stats.get('flows', 0):,}", "Last 15 minutes", "#22d3ee", "layers"),
        (
            "Open alerts",
            open_alerts,
            "Status = open",
            components.SEVERITY_COLORS["high"] if open_alerts else components.GOOD,
            "bell",
        ),
        ("Highest risk", f"{highest_risk:.0f}<span style='font-size:0.9rem;color:#8f9dbb'>/100</span>", "Max risk score", risk_color, "target"),
        ("Throughput", f"{capture.get('packets_per_second', 0):.1f} pkt/s", "Rolling 10s rate", "#a78bfa", "bolt"),
    ]
)

# The timeseries is always zero-filled, so a non-empty list does not mean traffic.
series = payload.get("flows_timeseries", []) or []
has_traffic = any(item.get("flows") for item in series)
labels = [item["label"] for item in series]

left, right = st.columns([3, 2])

with left:
    with components.panel("Traffic rate", "flows per minute · last 15 minutes"):
        if has_traffic:
            figure = go.Figure(
                go.Scatter(
                    x=labels,
                    y=[item["flows"] for item in series],
                    mode="lines",
                    name="flows",
                    line=dict(color=components.ACCENT, width=2.4, shape="spline"),
                    fill="tozeroy",
                    fillcolor="rgba(109, 124, 255, 0.18)",
                    hovertemplate="%{x}<br>%{y} flows<extra></extra>",
                )
            )
            st.plotly_chart(components.style_figure(figure, 218), width="stretch")
        else:
            components.empty_state("No flows stored in the last 15 minutes. Is capture running?")

with right:
    with components.panel("Alerts by severity", "open + acknowledged"):
        bands = alert_summary.get("by_severity", {}) or {}
        if any(bands.values()):
            order = ["critical", "high", "medium", "low"]
            names = [name for name in order if name in bands] + [k for k in bands if k not in order]
            figure = go.Figure(
                go.Bar(
                    x=[bands[name] for name in names],
                    y=[name.title() for name in names],
                    orientation="h",
                    marker_color=[components.SEVERITY_COLORS.get(name, "#64748b") for name in names],
                    marker_line_width=0,
                    text=[bands[name] for name in names],
                    textposition="outside",
                    cliponaxis=False,
                    hovertemplate="%{y}: %{x}<extra></extra>",
                )
            )
            figure.update_layout(xaxis=dict(showgrid=True, gridcolor="rgba(148,163,184,0.10)"))
            st.plotly_chart(components.style_figure(figure, 218), width="stretch")
        else:
            components.empty_state("No alerts. Rules and the anomaly model are both clean.")

with components.panel("Traffic volume", "bytes per minute · outbound vs inbound"):
    if has_traffic:
        figure = go.Figure()
        figure.add_trace(
            go.Scatter(
                x=labels,
                y=[item["bytes_out"] for item in series],
                mode="lines",
                name="bytes out",
                line=dict(color=components.SEVERITY_COLORS["high"], width=2, shape="spline"),
                fill="tozeroy",
                fillcolor="rgba(251, 146, 60, 0.14)",
            )
        )
        figure.add_trace(
            go.Scatter(
                x=labels,
                y=[item["bytes_in"] for item in series],
                mode="lines",
                name="bytes in",
                line=dict(color=components.SEVERITY_COLORS["low"], width=2, shape="spline"),
                fill="tozeroy",
                fillcolor="rgba(56, 189, 248, 0.12)",
            )
        )
        figure.update_layout(yaxis=dict(tickformat=".2s"))
        st.plotly_chart(components.style_figure(figure, 190), width="stretch")
    else:
        components.empty_state("No traffic volume data yet.")

bottom_left, bottom_right = st.columns([2, 3])

with bottom_left:
    with components.panel("Top talkers", "last 15 minutes"):
        talkers = payload.get("top_talkers", []) or []
        if talkers:
            components.table(
                ["source", "flows", "out", "in"],
                [
                    [
                        f"<span class='mono'>{item['src_ip']}</span>",
                        item["flows"],
                        human_bytes(item["bytes_out"]),
                        human_bytes(item["bytes_in"]),
                    ]
                    for item in talkers
                ],
                numeric=(1, 2, 3),
            )
        else:
            components.empty_state("No talkers in this window.")

with bottom_right:
    with components.panel("Triggered rules", "most frequent"):
        rules = payload.get("top_rules", []) or []
        if rules:
            components.table(
                ["rule", "name", "hits"],
                [
                    [
                        f"<span class='mono'>{row['rule_id']}</span>",
                        row["rule_name"],
                        row["count"],
                    ]
                    for row in rules
                ],
                numeric=(2,),
            )
        else:
            components.empty_state("No rule has triggered yet.")

st.markdown(
    f"<p class='ns-foot' style='margin-top:22px'>Mode <strong>{mode}</strong> · "
    f"Interface <strong>{capture.get('interface', 'n/a')}</strong> · "
    f"Database {flow_stats.get('flows', 0):,} flows / {alert_summary.get('total', 0):,} alerts · "
    "Pipeline capture → correlation → features → rules / anomaly → forecast → prevention → evaluation</p>",
    unsafe_allow_html=True,
)
