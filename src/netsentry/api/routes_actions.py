"""Prevention / response endpoints (Phase 3 placeholder with real policy)."""

from __future__ import annotations

from fastapi import APIRouter, Request

router = APIRouter()
TAG = "actions"


@router.get("/actions")
def actions(request: Request) -> dict:
    settings = request.app.state.settings
    return {
        "enabled": False,
        "phase": 3,
        "mode": settings.mode,
        "reason": "Prevention engine Phase 3 mein enable hoga. Abhi NetSentry monitor-only hai.",
        "actions": [],
        "pending_approvals": [],
    }


@router.get("/actions/policy")
def policy(request: Request) -> dict:
    settings = request.app.state.settings
    cfg = settings.prevention or {}
    return {
        "mode": settings.mode,
        "defaults": cfg.get("defaults", {}),
        "thresholds": cfg.get("thresholds", {}),
        "actions": cfg.get("actions", {}),
        "allowlist": cfg.get("allowlist", {}),
    }
