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

# In API-only mode the capture counters really are 0 (the runtime process is not
# running). Without the note it looked as if everything was dead.
if health.get("note"):
    st.info(health["note"])

c1, c2, c3, c4 = st.columns(4)
# In API-only mode the capture counters do not exist at all; showing 0 would be
# misleading (flows/alerts are still in the DB), so we show "-" in that case.
def _counter(key: str) -> str:
    if not capture:
        return "-"
    return f"{capture.get(key, 0):,}"


components.kpi_grid(
    [
        ("Packets", _counter("packets_seen"), "Parsed this run"),
        ("Flows", _counter("flows_seen"), "Aggregated"),
        ("Alerts", _counter("alerts_raised"), "Raised this run"),
        ("Dropped", _counter("queue_dropped"), "Queue overflow"),
    ]
)

components.section("Capture", "interface and errors")
st.json(
    {
        "interface": capture.get("interface"),
        "packets_per_second": capture.get("packets_per_second"),
        "capture_errors": capture.get("capture_errors"),
        "last_error": capture.get("last_error"),
    },
    expanded=True,
)

components.section("Queue and processing")
st.json(queue, expanded=False)

components.section("Detection", "ticks and rule engine")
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

components.section("Anomaly model", "Isolation Forest state")
st.json(anomaly, expanded=True)
if anomaly.get("state") == "warming_up":
    st.info(
        f"Learning the baseline: {anomaly.get('samples_buffered', 0)}/"
        f"{anomaly.get('min_samples', 0)} samples. After that the Isolation Forest is "
        "fitted and the anomaly score becomes available."
    )

left, right = st.columns(2)
with left:
    components.section("Feature engine")
    st.json(features, expanded=True)
with right:
    components.section("Database", "row counts")
    st.json(database, expanded=True)

components.section("Socket correlation", "packet → PID")
st.json(sockets, expanded=True)
