"""NetSentry Streamlit dashboard entry point.

This file only defines navigation. `pages/` auto-discovery used to show file
names ("app", "actions") in the sidebar; now explicit `st.Page` titles and icons
are used (auto-discovery is turned off).

Every page has an explicit `url_path`, so bookmarks and documentation links stay
stable across releases.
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
    # The default page is always served at "/" - Streamlit ignores `url_path` for it, and
    # requesting /overview shows a "Page not found" toast before falling back to "/".
    st.Page(
        PAGES_DIR / "pages" / "overview.py",
        title="Live overview",
        icon="🛡️",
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

# `set_page_config` must be the first Streamlit call on a page, so the sidebar
# branding lives in `components.page_setup` (called by every page script).
st.navigation(PAGES).run()
