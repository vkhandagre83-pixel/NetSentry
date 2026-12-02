"""HTTP client used by the Streamlit dashboard."""

from __future__ import annotations

import os
from typing import Any

import httpx

DEFAULT_BASE = os.getenv("NETSENTRY_API_BASE_URL", "http://127.0.0.1:8000")
TIMEOUT = 4.0


def api_base() -> str:
    return os.getenv("NETSENTRY_API_BASE_URL", DEFAULT_BASE).rstrip("/")


def get(path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    url = f"{api_base()}{path}"
    try:
        response = httpx.get(url, params=params, timeout=TIMEOUT)
        response.raise_for_status()
        data = response.json()
        return data if isinstance(data, dict) else {"data": data}
    except httpx.HTTPStatusError as exc:
        return {"error": f"HTTP {exc.response.status_code}", "detail": exc.response.text[:300]}
    except httpx.HTTPError as exc:
        return {"error": "api_unreachable", "detail": str(exc)}
    except ValueError:
        return {"error": "invalid_json"}


def post(path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    url = f"{api_base()}{path}"
    try:
        response = httpx.post(url, params=params, timeout=TIMEOUT)
        response.raise_for_status()
        return response.json()
    except Exception as exc:  # pragma: no cover - dashboard side
        return {"error": str(exc)}


def is_online() -> bool:
    result = get("/api/health")
    return "error" not in result


# ---- convenience wrappers ------------------------------------------------- #
def overview(minutes: int = 15) -> dict:
    return get("/api/dashboard/overview", {"minutes": minutes})


def health() -> dict:
    return get("/api/health")


def flows(limit: int = 200, src_ip: str | None = None, app_protocol: str | None = None) -> dict:
    params: dict[str, Any] = {"limit": limit}
    if src_ip:
        params["src_ip"] = src_ip
    if app_protocol:
        params["app_protocol"] = app_protocol
    return get("/api/events/flows", params)


def alerts(limit: int = 100, severity: str | None = None, status: str | None = None) -> dict:
    params: dict[str, Any] = {"limit": limit}
    if severity:
        params["severity"] = severity
    if status:
        params["status"] = status
    return get("/api/alerts", params)


def acknowledge(alert_id: int) -> dict:
    return post(f"/api/alerts/{alert_id}/ack")


def processes(limit: int = 200) -> dict:
    return get("/api/host/processes", {"limit": limit})


def predictions() -> dict:
    return get("/api/forecasts")


def actions() -> dict:
    return get("/api/actions")


def action_policy() -> dict:
    return get("/api/actions/policy")
