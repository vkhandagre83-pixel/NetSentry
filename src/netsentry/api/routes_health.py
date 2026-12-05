"""Health and system endpoints."""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Request

from ..database import db_stats
from ..host.resource_collector import ResourceCollector

router = APIRouter()
TAG = "health"

_resources = ResourceCollector()


def _runtime_state(request: Request) -> Any:
    return getattr(request.app.state, "netsentry", None)


@router.get("/health")
def health(request: Request) -> dict:
    settings = request.app.state.settings
    state = _runtime_state(request)
    payload: dict[str, Any] = {
        "status": "ok",
        "name": settings.name,
        "version": settings.version,
        "mode": settings.mode,
        "environment": settings.environment,
        "uptime_seconds": round(time.time() - request.app.state.started_at, 1),
        "database": db_stats(),
    }
    if state is not None:
        payload["capture"] = state.health.snapshot()
        payload["queue"] = state.queue.stats()
        payload["features"] = state.features.stats()
        payload["detection"] = state.detection.status()
        payload["rule_engine"] = state.rules.stats()
        payload["socket_correlation"] = {
            "table_size": state.sockets.table.size,
            "version": state.sockets.table.version,
            "last_error": state.sockets.last_error,
        }
    else:
        payload["status"] = "api-only"
        payload["note"] = "The capture runtime is not running in this process (API mode only)."
    return payload


@router.get("/system")
def system() -> dict:
    return _resources.snapshot()
