"""FastAPI application factory."""

from __future__ import annotations

import hmac
import time
from typing import Any, Awaitable, Callable

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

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

    # Optional bearer-token auth (NETSENTRY_API_TOKEN). Set na ho to purana
    # behaviour - lab ke liye loopback-only. Health aur docs public rehte hain
    # taaki docker healthcheck aur Swagger bina token ke khul sakein.
    token = (settings.api.token or "").strip()
    if token:
        if len(token) < 16:
            log.warning(
                "NETSENTRY_API_TOKEN sirf %d characters ka hai - kam se kam 16 use karo",
                len(token),
            )
        public_paths = {
            "/",
            "/api/health",
            "/docs",
            "/redoc",
            "/openapi.json",
            "/docs/oauth2-redirect",
        }

        @app.middleware("http")
        async def require_token(
            request: Request, call_next: Callable[[Request], Awaitable[Any]]
        ) -> Any:
            if request.method == "OPTIONS" or request.url.path in public_paths:
                return await call_next(request)
            header = request.headers.get("authorization", "")
            supplied = header[7:].strip() if header.lower().startswith("bearer ") else ""
            if not supplied or not hmac.compare_digest(supplied, token):
                return JSONResponse(
                    status_code=401,
                    content={"detail": "auth token required (Authorization: Bearer ...)"},
                )
            return await call_next(request)

        log.info("API token auth ON - health aur docs public, baaki sab bearer token maangta hai")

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
