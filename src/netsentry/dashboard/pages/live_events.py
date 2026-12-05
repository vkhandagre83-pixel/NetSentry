"""Live events: recent flows, filterable, auto-refresh."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import streamlit as st

SRC = Path(__file__).resolve().parents[3]
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.dashboard import api_client, components  # noqa: E402

components.page_setup("Live events", "📡")

top = st.columns([2, 2, 1, 1])
protocol = top[0].selectbox("App protocol", ["any", "dns", "http", "tls", "ssh", "smb", "rdp"], index=0)
src_filter = top[1].text_input("Source IP contains", "")
limit = top[2].number_input("Rows", min_value=20, max_value=1000, value=200, step=20)
auto = top[3].checkbox("Auto refresh", value=False)

payload = api_client.flows(limit=int(limit), src_ip=src_filter or None, app_protocol=None if protocol == "any" else protocol)

if components.api_guard(payload):
    rows = payload.get("flows", [])
    st.caption(f"{payload.get('count', 0)} flow(s) · newest first")
    frame = components.flows_dataframe(rows)
    if frame.empty:
        components.empty_state(
            "No flows found. Is live capture running? Start `python run_netsentry.py run` "
            "and send traffic from Kali."
        )
    else:
        st.dataframe(frame, width="stretch", hide_index=True, height=560)
        st.download_button(
            "Download CSV",
            data=frame.to_csv(index=False).encode("utf-8"),
            file_name="netsentry_flows.csv",
            mime="text/csv",
        )

if auto:
    time.sleep(5)
    st.rerun()
