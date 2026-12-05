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

components.page_setup("Processes", "🧠")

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

st.caption(
    f"{len(frame)} process(es) (latest sample) · without admin some connections may stay 'unknown'"
)
st.dataframe(frame, width="stretch", hide_index=True, height=520)

components.section("Network-active processes", "connections > 0")
active = frame[frame["connections"] > 0]
if active.empty:
    components.empty_state("No socket was correlated to a process.")
else:
    st.dataframe(active, width="stretch", hide_index=True)
