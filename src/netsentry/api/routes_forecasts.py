"""Forecast endpoints - Model A (next event) + Model B (10-minute horizon risk)."""

from __future__ import annotations

from fastapi import APIRouter, Request

from ..storage.forecast_repository import ForecastRepository

router = APIRouter()
TAG = "forecasts"

_repo = ForecastRepository()


@router.get("/forecasts")
def forecasts(request: Request) -> dict:
    settings = request.app.state.settings
    cfg = settings.forecasting or {}
    state = getattr(request.app.state, "netsentry", None)

    thresholds = cfg.get("thresholds") or {}

    if state is not None and getattr(state, "forecasts", None) is not None:
        payload = dict(state.forecasts.result())
        payload["status"] = state.forecasts.status()
        payload["thresholds"] = thresholds
        payload["priority_weights"] = cfg.get("priority_weights", {})
        payload["source"] = "live"
        payload["models_ready"] = bool(getattr(state.forecasts, "ready", False))
        return payload

    snapshot = _repo.latest_snapshot(within_seconds=600)
    # Dashboard ko batana zaroori hai ki training commands dikhani hain ya nahi;
    # "forecast store nahi hui" ka matlab "models missing" nahi hota.
    models_ready = (settings.paths.models_dir / "horizon_risk_model.joblib").exists()
    return {
        "enabled": bool(snapshot.get("active") or snapshot.get("watchlist")),
        "models_ready": models_ready,
        "generated_at": snapshot.get("generated_at"),
        "horizon_minutes": cfg.get("horizon_minutes", 10),
        "active": snapshot.get("active", []),
        "watchlist": snapshot.get("watchlist", []),
        "primary_risk": snapshot.get("primary_risk"),
        "thresholds": thresholds,
        "priority_weights": cfg.get("priority_weights", {}),
        "source": "database",
        "reason": None
        if snapshot.get("active") or snapshot.get("watchlist")
        else "Abhi koi forecast store nahi hui. Sensor (`run`) chalu karo - forecast thread har 20s mein chalta hai.",
    }


@router.get("/forecasts/history")
def forecast_history(limit: int = 100) -> dict:
    rows = _repo.recent(limit=max(1, min(limit, 500)))
    return {"count": len(rows), "forecasts": rows}
