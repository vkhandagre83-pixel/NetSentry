"""System health: capture, queue, anomaly model, database."""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

SRC = Path(__file__).resolve().parents[3]
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.dashboard import api_client, components  # noqa: E402

components.page_setup(
    "System health",
    "🩺",
    "Capture, queue, detection, anomaly baseline and storage - at a glance",
)
components.sidebar_footer()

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

# In API-only mode the capture counters really are 0 (the runtime process is not
# running). Without the note it looked as if everything was dead.
if health.get("note"):
    st.info(health["note"])

status = str(health.get("status", "unknown"))
healthy = status.lower() in ("ok", "healthy")
st.markdown("")
left, right = st.columns([3, 2], vertical_alignment="center")
with left:
    st.markdown(
        f"<div class='ns-pill'><span class='ns-dot' style='background:"
        f"{components.GOOD if healthy else components.BAD}'></span>"
        f"API <strong>{status}</strong> · uptime {health.get('uptime_seconds', 0):.0f}s · "
        f"mode <strong>{health.get('mode')}</strong></div>",
        unsafe_allow_html=True,
    )
with right:
    components.chips(
        [
            ("Anomaly", str(anomaly.get("state", "off")).replace("_", " "),
             components.GOOD if anomaly.get("state") == "ready" else components.WARN),
            ("Entities", f"{features.get('entities', 0):,}", "#64748b"),
            ("Queue", f"{queue.get('depth', 0)}", "#64748b"),
        ]
    )


def _counter(key: str) -> str:
    """In API-only mode the capture counters do not exist; show '-' instead of 0."""
    if not capture:
        return "-"
    return f"{capture.get(key, 0):,}"


st.write("")
components.kpi_grid(
    [
        ("Packets", _counter("packets_seen"), "Parsed this run", components.ACCENT, "activity"),
        ("Flows", _counter("flows_seen"), "Aggregated", "#22d3ee", "layers"),
        ("Alerts", _counter("alerts_raised"), "Raised this run", components.SEVERITY_COLORS["high"], "bell"),
        ("Dropped", _counter("queue_dropped"), "Queue overflow", components.BAD, "shield-check"),
    ]
)

left, right = st.columns([3, 2])

with left:
    with components.panel("Capture", "interface, rate and errors"):
        st.dataframe(
            [
                {"metric": "Interface", "value": capture.get("interface") or "n/a"},
                {"metric": "Packets / second", "value": capture.get("packets_per_second")},
                {"metric": "Capture errors", "value": capture.get("capture_errors")},
                {"metric": "Last error", "value": capture.get("last_error") or "none"},
            ],
            width="stretch",
            hide_index=True,
        )

with right:
    with components.panel("Anomaly model", "Isolation Forest baseline"):
        state = str(anomaly.get("state", "off")).replace("_", " ")
        buffered = int(anomaly.get("samples_buffered", 0) or 0)
        required = max(1, int(anomaly.get("min_samples", 1) or 1))
        st.markdown(
            f"<p class='ns-foot'>State <strong>{state}</strong> · trained on "
            f"<strong>{anomaly.get('trained_samples', 0):,}</strong> vectors</p>",
            unsafe_allow_html=True,
        )
        st.progress(min(1.0, buffered / required), text=f"buffer {buffered}/{required}")
        if anomaly.get("state") == "warming_up":
            st.caption(
                "Learning the baseline. Rules keep detecting meanwhile; the anomaly score "
                "is added once the model is fitted."
            )
        st.caption(
            f"score bounds {anomaly.get('score_bounds')} · retrain interval "
            f"is configuration driven"
        )

with components.panel("Queue and processing"):
    cols = st.columns(4)
    cols[0].metric("Depth", f"{queue.get('depth', 0):,}")
    cols[1].metric("Enqueued", f"{queue.get('enqueued', 0):,}")
    cols[2].metric("Dropped", f"{queue.get('dropped', 0):,}")
    cols[3].metric("Max size", f"{queue.get('maxsize', 0):,}")

left, right = st.columns(2)
with left:
    with components.panel("Detection", "ticks, rules and entities"):
        st.dataframe(
            [
                {"metric": "Ticks", "value": detection.get("ticks")},
                {"metric": "Evaluations", "value": detection.get("evaluations")},
                {"metric": "Alerts (this run)", "value": detection.get("alerts")},
                {"metric": "Tracked entities", "value": detection.get("tracked_entities")},
                {"metric": "Rules loaded", "value": (health.get("rule_engine") or {}).get("rules")},
            ],
            width="stretch",
            hide_index=True,
        )
with right:
    with components.panel("Database", "row counts"):
        st.dataframe(
            [{"table": name, "rows": count} for name, count in database.items()],
            width="stretch",
            hide_index=True,
        )

with components.panel("Feature engine and socket correlation", "what detection can see"):
    cols = st.columns(2)
    with cols[0]:
        st.caption("Feature engine")
        st.dataframe(
            [{"metric": name, "value": value} for name, value in features.items()],
            width="stretch",
            hide_index=True,
        )
    with cols[1]:
        st.caption("Socket correlation (packet → PID)")
        st.dataframe(
            [{"metric": name, "value": value} for name, value in sockets.items()],
            width="stretch",
            hide_index=True,
        )
