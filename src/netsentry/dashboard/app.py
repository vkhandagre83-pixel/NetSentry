"""NetSentry Streamlit dashboard entry point.

Yahan sirf navigation define hoti hai. Pehle `pages/` ka auto-discovery chalta tha,
jisse sidebar me file names ("app", "actions") dikhte the; ab explicit `st.Page`
titles + icons use hote hain (auto-discovery off ho jaati hai).
"""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

PAGES_DIR = Path(__file__).resolve().parent
SRC = Path(__file__).resolve().parents[2]
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

PAGES = [
    st.Page(PAGES_DIR / "pages" / "overview.py", title="Live overview", icon="🛡️", default=True),
    st.Page(PAGES_DIR / "pages" / "alerts.py", title="Alerts", icon="🚨"),
    st.Page(PAGES_DIR / "pages" / "flows.py", title="Flow explorer", icon="🧭"),
    st.Page(PAGES_DIR / "pages" / "forecasts.py", title="Forecasts", icon="🔮"),
    st.Page(PAGES_DIR / "pages" / "live_events.py", title="Live events", icon="📡"),
    st.Page(PAGES_DIR / "pages" / "processes.py", title="Processes", icon="🧠"),
    st.Page(PAGES_DIR / "pages" / "system_health.py", title="System health", icon="🩺"),
    st.Page(PAGES_DIR / "pages" / "actions.py", title="Response actions", icon="🛠️"),
]

st.navigation(PAGES).run()
