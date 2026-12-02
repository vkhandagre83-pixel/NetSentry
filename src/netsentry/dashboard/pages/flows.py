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

components.page_setup("Flow explorer", "🧭")

minutes = st.slider("Window (minutes)", 5, 120, 15, 5)
stats = api_client.get("/api/events/stats", {"minutes": minutes})
series = api_client.get("/api/events/timeseries", {"minutes": minutes, "buckets": 30})
talkers = api_client.get("/api/events/top-talkers", {"minutes": minutes, "limit": 12})

if not components.api_guard(stats):
    st.stop()

components.metric_row(
    [
        ("Flows", f"{stats.get('flows', 0):,}", None),
        ("Outbound", human_bytes(stats.get("bytes_out", 0)), None),
        ("Inbound", human_bytes(stats.get("bytes_in", 0)), None),
        ("Sources", stats.get("unique_sources", 0), None),
        ("Destinations", stats.get("unique_destinations", 0), None),
    ]
)

data = series.get("series", []) if "error" not in series else []
# Series ke buckets hamesha present hote hain (zero-filled), isliye sirf `data`
# check karne se khaali axes wala chart ban jaata tha.
if any(bucket.get("flows") for bucket in data):
    figure = go.Figure()
    figure.add_trace(go.Bar(x=[d["label"] for d in data], y=[d["flows"] for d in data], name="flows"))
    figure.update_layout(height=300, title="Flows per bucket", margin=dict(l=10, r=10, t=40, b=10))
    st.plotly_chart(figure, use_container_width=True)
else:
    st.caption(f"Last {minutes} minutes mein koi flow nahi.")

left, right = st.columns([3, 2])

with left:
    st.subheader("Top sources")
    rows = talkers.get("talkers", []) if "error" not in talkers else []
    if rows:
        st.dataframe(
            [
                {
                    "source": row["src_ip"],
                    "flows": row["flows"],
                    "bytes out": human_bytes(row["bytes_out"]),
                    "bytes in": human_bytes(row["bytes_in"]),
                }
                for row in rows
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.caption("Window mein koi flow nahi.")

with right:
    st.subheader("Protocol mix")
    flows_payload = api_client.flows(limit=1000)
    rows = flows_payload.get("flows", []) if "error" not in flows_payload else []
    # `/events/flows` window param nahi leta (latest N rows deta hai), isliye
    # slider ka window yahan filter karna zaroori hai - warna 0 flows wale
    # window par bhi all-time protocol mix dikh jaata tha.
    cutoff = time.time() - minutes * 60
    rows = [row for row in rows if float(row.get("ts_end") or 0) >= cutoff]
    if rows:
        counts: dict[str, int] = {}
        for row in rows:
            key = row.get("app_protocol") or row.get("protocol") or "other"
            counts[key] = counts.get(key, 0) + 1
        figure = go.Figure(data=[go.Pie(labels=list(counts.keys()), values=list(counts.values()), hole=0.4)])
        figure.update_layout(height=320, margin=dict(l=10, r=10, t=10, b=10))
        st.plotly_chart(figure, use_container_width=True)
    else:
        st.caption(f"Last {minutes} minutes mein koi flow nahi.")
