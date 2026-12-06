"""Host processes: latest psutil snapshot with connection counts."""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import streamlit as st

SRC = Path(__file__).resolve().parents[3]
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.dashboard import api_client, components  # noqa: E402

components.page_setup(
    "Processes",
    "🧠",
    "Host process snapshot: CPU, memory and how many sockets each process holds",
)
components.sidebar_footer()

with components.panel("Snapshot", "row limit"):
    limit = st.slider("Rows", 10, 400, 60, 10)

payload = api_client.processes(limit=int(limit))
if not components.api_guard(payload):
    st.stop()

rows = payload.get("processes", [])
if not rows:
    components.empty_state(
        "No host sample has been stored yet. Once the capture runtime is running, a "
        "snapshot arrives every 5 seconds."
    )
    st.stop()

frame = pd.DataFrame(rows)
frame["time"] = pd.to_datetime(frame["ts"], unit="s", utc=True).dt.tz_convert("Asia/Kolkata")
frame = frame[["time", "pid", "process_name", "username", "cpu_percent", "memory_mb", "connections"]]
frame = frame.sort_values(["connections", "cpu_percent"], ascending=False)

active = frame[frame["connections"] > 0]
top = frame.iloc[0] if not frame.empty else None

components.kpi_grid(
    [
        ("Processes", f"{len(frame):,}", "latest sample", components.ACCENT, "layers"),
        ("Network active", f"{len(active):,}", "connections > 0", "#22d3ee", "activity"),
        ("Total sockets", f"{int(frame['connections'].sum()):,}", "across all processes", "#a78bfa", "target"),
        (
            "Busiest process",
            str(top["process_name"]) if top is not None else "n/a",
            f"{int(top['connections'])} socket(s)" if top is not None else "",
            components.SEVERITY_COLORS["high"],
            "bolt",
        ),
    ]
)
st.write("")

with components.panel("All processes", f"{len(frame)} process(es) · latest sample"):
    st.caption("Without admin rights some sockets stay 'unknown', so the count can be low.")
    st.dataframe(frame, width="stretch", hide_index=True, height=460)

with components.panel("Network-active processes", "connections > 0"):
    if active.empty:
        components.empty_state("No socket was correlated to a process.")
    else:
        st.dataframe(active, width="stretch", hide_index=True, height=320)
