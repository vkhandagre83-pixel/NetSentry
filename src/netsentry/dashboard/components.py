"""Shared Streamlit UI pieces: theme, cards, charts and guards."""

from __future__ import annotations

from typing import Any

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

SEVERITY_COLORS = {
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#f59e0b",
    "low": "#38bdf8",
}

ACCENT = "#6366f1"
ACCENT_SOFT = "rgba(99, 102, 241, 0.14)"
SURFACE = "#111827"
SURFACE_BORDER = "rgba(148, 163, 184, 0.18)"
TEXT_MUTED = "#94a3b8"

_THEME_CSS = """
<style>
  :root {
    --ns-accent: #6366f1;
    --ns-surface: rgba(17, 24, 39, 0.86);
    --ns-border: rgba(148, 163, 184, 0.18);
    --ns-muted: #94a3b8;
  }
  .block-container {padding-top: 2.2rem; padding-bottom: 3rem; max-width: 1400px;}
  h1, h2, h3 {letter-spacing: -0.02em;}
  h1 {font-weight: 650;}

  /* Page header */
  .ns-hero {
    display: flex; align-items: center; gap: 14px;
    padding: 18px 22px; margin-bottom: 14px;
    border: 1px solid var(--ns-border); border-radius: 16px;
    background:
      radial-gradient(1200px 200px at 0% 0%, rgba(99,102,241,0.18), transparent 60%),
      linear-gradient(135deg, rgba(30,41,59,0.85), rgba(15,23,42,0.65));
  }
  .ns-hero-icon {font-size: 1.9rem; line-height: 1;}
  .ns-hero-title {font-size: 1.55rem; font-weight: 650; margin: 0;}
  .ns-hero-sub {font-size: 0.86rem; color: var(--ns-muted); margin: 3px 0 0;}

  /* KPI cards */
  .ns-kpi {
    border: 1px solid var(--ns-border); border-radius: 14px;
    padding: 14px 16px 12px; background: var(--ns-surface);
    box-shadow: 0 1px 2px rgba(0,0,0,0.18);
    border-top: 3px solid var(--ns-kpi-accent, var(--ns-accent));
    min-height: 96px;
  }
  .ns-kpi-label {
    font-size: 0.72rem; letter-spacing: 0.08em; text-transform: uppercase;
    color: var(--ns-muted); margin-bottom: 6px;
  }
  .ns-kpi-value {font-size: 1.65rem; font-weight: 650; line-height: 1.1;}
  .ns-kpi-sub {font-size: 0.74rem; color: var(--ns-muted); margin-top: 6px;}

  /* Mode pill */
  .ns-pill {
    display: inline-flex; align-items: center; gap: 8px;
    padding: 5px 12px; border-radius: 999px; font-size: 0.78rem; font-weight: 600;
    border: 1px solid var(--ns-border); background: rgba(15,23,42,0.6);
  }
  .ns-dot {width: 8px; height: 8px; border-radius: 50%; display: inline-block;}

  /* Section heading */
  .ns-section {display:flex; align-items:baseline; gap:10px; margin: 22px 0 8px;}
  .ns-section-title {font-size: 1.02rem; font-weight: 650;}
  .ns-section-note {font-size: 0.78rem; color: var(--ns-muted);}

  /* Cards wrapping charts */
  .ns-card {
    border: 1px solid var(--ns-border); border-radius: 14px;
    padding: 6px 10px 2px; background: var(--ns-surface);
  }
  .ns-empty {
    border: 1px dashed var(--ns-border); border-radius: 14px;
    padding: 26px; text-align: center; color: var(--ns-muted); font-size: 0.88rem;
  }
  div[data-testid="stDataFrame"] {border-radius: 12px; overflow: hidden;}
  section[data-testid="stSidebar"] {border-right: 1px solid var(--ns-border);}
</style>
"""


def page_setup(title: str, icon: str = "🛡️", subtitle: str | None = None) -> None:
    st.set_page_config(
        page_title=f"NetSentry · {title}",
        page_icon=icon,
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(_THEME_CSS, unsafe_allow_html=True)
    st.markdown(
        f"""
        <div class="ns-hero">
          <div class="ns-hero-icon">{icon}</div>
          <div>
            <p class="ns-hero-title">{title}</p>
            <p class="ns-hero-sub">{subtitle or "Local network telemetry, detection and response lab"}</p>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def section(title: str, note: str = "") -> None:
    st.markdown(
        f'<div class="ns-section"><span class="ns-section-title">{title}</span>'
        f'<span class="ns-section-note">{note}</span></div>',
        unsafe_allow_html=True,
    )


def kpi_grid(items: list[tuple[str, Any, str | None]], accent: str | None = None) -> None:
    """Render a row of KPI cards: (label, value, note)."""
    columns = st.columns(len(items))
    for column, (label, value, note) in zip(columns, items, strict=True):
        column.markdown(
            f"""
            <div class="ns-kpi" style="--ns-kpi-accent:{accent or ACCENT}">
              <div class="ns-kpi-label">{label}</div>
              <div class="ns-kpi-value">{value}</div>
              <div class="ns-kpi-sub">{note or ""}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def metric_row(items: list[tuple[str, Any, str | None]]) -> None:
    kpi_grid(items)


def style_figure(figure: go.Figure, height: int = 300) -> go.Figure:
    """Apply the shared dark chart theme."""
    figure.update_layout(
        height=height,
        margin=dict(l=12, r=12, t=12, b=8),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(size=12, color="#cbd5f5"),
        xaxis=dict(showgrid=False, zeroline=False, linecolor=SURFACE_BORDER),
        yaxis=dict(gridcolor="rgba(148,163,184,0.12)", zeroline=False),
        legend=dict(orientation="h", yanchor="bottom", y=1.0, x=0),
        hoverlabel=dict(bgcolor="#0f172a", bordercolor=SURFACE_BORDER),
    )
    return figure


def api_guard(payload: dict[str, Any]) -> bool:
    """Show a friendly message when the API is down and return False."""
    if payload.get("error") == "api_unreachable":
        st.error(
            "The NetSentry API is unreachable. Start `python run_netsentry.py run` "
            "(or the `api` command), then refresh this page."
        )
        st.caption(f"Base URL: {payload.get('detail', '')}")
        return False
    if payload.get("error"):
        st.error(f"API error: {payload.get('error')} - {payload.get('detail', '')}")
        return False
    return True


def mode_banner(mode: str) -> None:
    palette = {
        "monitor-only": ("#38bdf8", "Detect and alert only. No action is executed."),
        "soft-prevention": ("#f59e0b", "Reversible actions, only after approval."),
        "hard-containment": ("#ef4444", "Disruptive actions, only after approval."),
    }
    color, note = palette.get(mode, ("#94a3b8", "Unknown mode."))
    st.markdown(
        f'<div class="ns-pill"><span class="ns-dot" style="background:{color}"></span>'
        f'Mode: <strong>{mode}</strong> · {note}</div>',
        unsafe_allow_html=True,
    )


def severity_badge(severity: str) -> str:
    color = SEVERITY_COLORS.get(str(severity).lower(), "#64748b")
    return (
        f"<span style='background:{color};color:#0b1120;padding:2px 9px;border-radius:999px;"
        f"font-size:0.72rem;font-weight:700;letter-spacing:0.04em'>{str(severity).upper()}</span>"
    )


def empty_state(message: str) -> None:
    st.markdown(f'<div class="ns-empty">{message}</div>', unsafe_allow_html=True)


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
    st.sidebar.caption(
        "Default mode is monitor-only. Evidence is metadata only - the payload is never stored."
    )
