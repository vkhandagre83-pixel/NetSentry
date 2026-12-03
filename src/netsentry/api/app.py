"""FastAPI application factory."""

from __future__ import annotations

import time
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from ..database import init_db
from ..logging_setup import get_logger
from ..prevention.service import PreventionService
from ..settings import Settings, load_settings
from . import routes_actions, routes_alerts, routes_dashboard, routes_events, routes_forecasts, routes_health

log = get_logger("api.app")


def create_app(settings: Settings | None = None, state: Any = None) -> FastAPI:
    """API banao. `state` optional hai - bina capture ke bhi read-only API chalti hai."""
    settings = settings or load_settings()
    init_db(settings.paths.database)

    app = FastAPI(
        title=f"{settings.name} API",
        version=settings.version,
        description="NetSentry lab sensor API - local telemetry, detections aur health.",
    )
    app.state.netsentry = state
    app.state.settings = settings
    app.state.started_at = time.time()

    # Runtime apni service deta hai (forecast loop usi ko feed karta hai); API-only
    # mode mein bhi wahi policy/DB use hoti hai, isliye proposals audit hote hain.
    existing = getattr(state, "prevention", None) if state is not None else None
    app.state.prevention = existing or PreventionService(settings)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:8501", "http://127.0.0.1:8501"],
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )

    for module in (
        routes_health,
        routes_events,
        routes_alerts,
        routes_forecasts,
        routes_actions,
        routes_dashboard,
    ):
        app.include_router(module.router, prefix="/api", tags=[module.TAG])

    @app.get("/", include_in_schema=False)
    def index() -> dict:
        return {
            "name": settings.name,
            "version": settings.version,
            "mode": settings.mode,
            "docs": "/docs",
            "endpoints": [
                "/api/health",
                "/api/events/flows",
                "/api/alerts",
                "/api/dashboard/overview",
            ],
        }

    log.info("API ready: http://%s:%s", settings.api.host, settings.api.port)
    return app
