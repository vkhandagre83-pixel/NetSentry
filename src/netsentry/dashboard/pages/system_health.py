"""System health: capture, queue, anomaly model, database."""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

SRC = Path(__file__).resolve().parents[3]
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.dashboard import api_client, components  # noqa: E402

components.page_setup("System health", "🩺")

health = api_client.health()
if not components.api_guard(health):
    st.stop()

capture = health.get("capture", {}) or {}
queue = health.get("queue", {}) or {}
detection = health.get("detection", {}) or {}
anomaly = detection.get("anomaly", {}) or {}
features = health.get("features", {}) or {}
database = health.get("database", {}) or {}
sockets = health.get("socket_correlation", {}) or {}

st.caption(f"Status: `{health.get('status')}` · Uptime: {health.get('uptime_seconds', 0)}s · Mode `{health.get('mode')}`")

# API-only mode me capture counters sach me 0 hote hain (runtime process nahi
# chal raha). Bina note dikhaye ye pagal lagta tha ki sab kuch dead hai.
if health.get("note"):
    st.info(health["note"])

c1, c2, c3, c4 = st.columns(4)
# API-only mode mein capture counters maujood hi nahi hote; 0 dikhana jhooth lagta
# hai (DB mein flows/alerts pade hote hain), isliye aise case mein "-" dikhate hain.
def _counter(key: str) -> str:
    if not capture:
        return "-"
    return f"{capture.get(key, 0):,}"


c1.metric("Packets", _counter("packets_seen"))
c2.metric("Flows", _counter("flows_seen"))
c3.metric("Alerts", _counter("alerts_raised"))
c4.metric("Dropped", _counter("queue_dropped"))

st.subheader("Capture")
st.json(
    {
        "interface": capture.get("interface"),
        "packets_per_second": capture.get("packets_per_second"),
        "capture_errors": capture.get("capture_errors"),
        "last_error": capture.get("last_error"),
    },
    expanded=True,
)

st.subheader("Queue and processing")
st.json(queue, expanded=False)

st.subheader("Detection")
st.json(
    {
        "ticks": detection.get("ticks"),
        "evaluations": detection.get("evaluations"),
        "alerts": detection.get("alerts"),
        "tracked_entities": detection.get("tracked_entities"),
        "rule_engine": health.get("rule_engine", {}),
    },
    expanded=False,
)

st.subheader("Anomaly model")
st.json(anomaly, expanded=True)
if anomaly.get("state") == "warming_up":
    st.info(
        f"Baseline learn ho raha hai: {anomaly.get('samples_buffered', 0)}/"
        f"{anomaly.get('min_samples', 0)} samples. Iske baad Isolation Forest fit hoga "
        "aur anomaly score available ho jayega."
    )

left, right = st.columns(2)
with left:
    st.subheader("Feature engine")
    st.json(features, expanded=True)
with right:
    st.subheader("Database")
    st.json(database, expanded=True)

st.subheader("Socket correlation")
st.json(sockets, expanded=True)
