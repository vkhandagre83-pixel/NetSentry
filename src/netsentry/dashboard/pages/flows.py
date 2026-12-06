"""Flow explorer: volume chart, top talkers, protocol mix."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import plotly.graph_objects as go
import streamlit as st

SRC = Path(__file__).resolve().parents[3]
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.dashboard import api_client, components  # noqa: E402
from netsentry.utils import human_bytes  # noqa: E402

components.page_setup(
    "Flow explorer",
    "🧭",
    "Aggregated flows: volume per bucket, top sources and the protocol mix",
)
components.sidebar_footer()

with components.panel("Window", "how far back to look"):
    minutes = st.slider("Window (minutes)", 5, 120, 15, 5)

stats = api_client.get("/api/events/stats", {"minutes": minutes})
series = api_client.get("/api/events/timeseries", {"minutes": minutes, "buckets": 30})
talkers = api_client.get("/api/events/top-talkers", {"minutes": minutes, "limit": 12})

if not components.api_guard(stats):
    st.stop()

components.kpi_grid(
    [
        ("Flows", f"{stats.get('flows', 0):,}", f"last {minutes} min", components.ACCENT, "activity"),
        ("Outbound", human_bytes(stats.get("bytes_out", 0)), "bytes sent", components.SEVERITY_COLORS["high"], "layers"),
        ("Inbound", human_bytes(stats.get("bytes_in", 0)), "bytes received", components.SEVERITY_COLORS["low"], "layers"),
        ("Sources", stats.get("unique_sources", 0), "distinct hosts", "#22d3ee", "target"),
        ("Destinations", stats.get("unique_destinations", 0), "distinct peers", "#a78bfa", "target"),
    ]
)
st.write("")

data = series.get("series", []) if "error" not in series else []
# The series buckets are always present (zero-filled), so checking only `data`
# produced a chart with empty axes.
if any(bucket.get("flows") for bucket in data):
    figure = go.Figure(
        go.Bar(
            x=[d["label"] for d in data],
            y=[d["flows"] for d in data],
            name="flows",
            marker_color=components.ACCENT,
            marker_line_width=0,
            hovertemplate="%{x}<br>%{y} flows<extra></extra>",
        )
    )
    with components.panel("Flows per bucket", f"last {minutes} minutes"):
        st.plotly_chart(components.style_figure(figure, 280), width="stretch")
else:
    components.empty_state(f"No flows in the last {minutes} minutes.")

left, right = st.columns([3, 2])

with left:
    with components.panel("Top sources", f"last {minutes} minutes"):
        rows = talkers.get("talkers", []) if "error" not in talkers else []
        if rows:
            components.table(
                ["source", "flows", "bytes out", "bytes in"],
                [
                    [row["src_ip"], row["flows"], human_bytes(row["bytes_out"]), human_bytes(row["bytes_in"])]
                    for row in rows
                ],
                numeric=(1, 2, 3),
                mono=(0,),
            )
        else:
            components.empty_state("No flows in this window.")

with right:
    with components.panel("Protocol mix", f"last {minutes} minutes"):
        flows_payload = api_client.flows(limit=1000)
        rows = flows_payload.get("flows", []) if "error" not in flows_payload else []
        # `/events/flows` takes no window parameter (it returns the latest N rows), so
        # the slider window must be filtered here - otherwise the all-time protocol mix
        # showed up even for a window with 0 flows.
        cutoff = time.time() - minutes * 60
        rows = [row for row in rows if float(row.get("ts_end") or 0) >= cutoff]
        if rows:
            counts: dict[str, int] = {}
            for row in rows:
                key = row.get("app_protocol") or row.get("protocol") or "other"
                counts[key] = counts.get(key, 0) + 1
            palette = [
                components.ACCENT,
                components.SEVERITY_COLORS["low"],
                components.SEVERITY_COLORS["medium"],
                components.SEVERITY_COLORS["high"],
                components.SEVERITY_COLORS["critical"],
            ]
            figure = go.Figure(
                data=[
                    go.Pie(
                        labels=list(counts.keys()),
                        values=list(counts.values()),
                        hole=0.58,
                        marker=dict(
                            colors=palette[: len(counts)],
                            line=dict(color="rgba(7,11,22,0.9)", width=2),
                        ),
                        textinfo="label+percent",
                    )
                ]
            )
            figure.update_layout(showlegend=False)
            st.plotly_chart(components.style_figure(figure, 300), width="stretch")
        else:
            components.empty_state(f"No flows in the last {minutes} minutes.")
