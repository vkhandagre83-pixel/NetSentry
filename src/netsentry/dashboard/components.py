"""Shared Streamlit UI pieces."""

from __future__ import annotations

from typing import Any

import pandas as pd
import streamlit as st

SEVERITY_COLORS = {
    "critical": "#b3121a",
    "high": "#d9480f",
    "medium": "#b7791f",
    "low": "#2b6cb0",
}


def page_setup(title: str, icon: str = "🛡️") -> None:
    st.set_page_config(page_title=f"NetSentry · {title}", page_icon=icon, layout="wide")
    st.title(f"{icon} {title}")


def api_guard(payload: dict[str, Any]) -> bool:
    """API down ho to friendly message dikhao aur False return karo."""
    if payload.get("error") == "api_unreachable":
        st.error(
            "NetSentry API reachable nahi hai. Pehle `python run_netsentry.py run` chalao "
            "(ya `api` command), phir yeh page refresh karo."
        )
        st.caption(f"Base URL: {payload.get('detail', '')}")
        return False
    if payload.get("error"):
        st.error(f"API error: {payload.get('error')} - {payload.get('detail', '')}")
        return False
    return True


def mode_banner(mode: str) -> None:
    if mode == "monitor-only":
        st.info("Mode: **monitor-only** - sirf detect aur alert. Koi action execute nahi hota.")
    elif mode == "soft-prevention":
        st.warning("Mode: **soft-prevention** - reversible actions approval ke baad.")
    else:
        st.error("Mode: **hard-containment** - disruptive actions approval ke baad.")


def severity_badge(severity: str) -> str:
    color = SEVERITY_COLORS.get(str(severity).lower(), "#4a5568")
    return (
        f"<span style='background:{color};color:#fff;padding:2px 8px;border-radius:10px;"
        f"font-size:0.75rem;font-weight:600'>{str(severity).upper()}</span>"
    )


def metric_row(items: list[tuple[str, Any, str | None]]) -> None:
    columns = st.columns(len(items))
    for column, (label, value, help_text) in zip(columns, items, strict=True):
        column.metric(label, value, help=help_text)


def flows_dataframe(rows: list[dict]) -> pd.DataFrame:
    if not rows:
        return pd.DataFrame()
    frame = pd.DataFrame(rows)
    keep = [
        "ts_end",
        "src_ip",
        "dst_ip",
        "dst_port",
        "protocol",
        "app_protocol",
        "packets",
        "bytes_out",
        "bytes_in",
        "direction",
        "process_name",
        "dns_qname",
        "tls_sni",
    ]
    frame = frame[[col for col in keep if col in frame.columns]]
    if "ts_end" in frame.columns:
        frame["time"] = pd.to_datetime(frame["ts_end"], unit="s", utc=True).dt.tz_convert("Asia/Kolkata")
        frame = frame.drop(columns=["ts_end"])
        frame = frame[["time"] + [c for c in frame.columns if c != "time"]]
    return frame.sort_values("time", ascending=False) if "time" in frame.columns else frame


def alerts_dataframe(rows: list[dict]) -> pd.DataFrame:
    if not rows:
        return pd.DataFrame()
    frame = pd.DataFrame(rows)
    frame["time"] = pd.to_datetime(frame["ts"], unit="s", utc=True).dt.tz_convert("Asia/Kolkata")
    frame["tags"] = frame["tags"].apply(lambda value: ", ".join(value) if isinstance(value, list) else value)
    columns = ["time", "severity", "risk_score", "rule_id", "entity_type", "entity_key", "title", "status"]
    return frame[[col for col in columns if col in frame.columns]]


def sidebar_footer() -> None:
    st.sidebar.divider()
    st.sidebar.caption("NetSentry · lab prototype")
    st.sidebar.caption("Default mode monitor-only. Evidence sirf metadata hai - payload kabhi store nahi hota.")
