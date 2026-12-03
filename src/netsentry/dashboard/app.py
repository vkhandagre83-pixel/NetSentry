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

# st.Page(file) bina url_path ke file-stem slug banata hai ("flows", "actions"),
# isliye titles wale URL (`/flow_explorer`, `/response_actions`) 404 ho jaate the.
# Ab har page ka slug explicit hai - dashboard links/documentation stable rehte hain.
PAGES = [
    st.Page(
        PAGES_DIR / "pages" / "overview.py",
        title="Live overview",
        icon="🛡️",
        url_path="overview",
        default=True,
    ),
    st.Page(PAGES_DIR / "pages" / "alerts.py", title="Alerts", icon="🚨", url_path="alerts"),
    st.Page(PAGES_DIR / "pages" / "flows.py", title="Flow explorer", icon="🧭", url_path="flows"),
    st.Page(
        PAGES_DIR / "pages" / "forecasts.py", title="Forecasts", icon="🔮", url_path="forecasts"
    ),
    st.Page(
        PAGES_DIR / "pages" / "live_events.py",
        title="Live events",
        icon="📡",
        url_path="live-events",
    ),
    st.Page(
        PAGES_DIR / "pages" / "processes.py", title="Processes", icon="🧠", url_path="processes"
    ),
    st.Page(
        PAGES_DIR / "pages" / "system_health.py",
        title="System health",
        icon="🩺",
        url_path="system-health",
    ),
    st.Page(
        PAGES_DIR / "pages" / "actions.py",
        title="Response actions",
        icon="🛠️",
        url_path="actions",
    ),
]

st.navigation(PAGES).run()
