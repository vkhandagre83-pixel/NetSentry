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
    """Build the API. `state` is optional - the read-only API works without capture."""
    settings = settings or load_settings()
    init_db(settings.paths.database)

    app = FastAPI(
        title=f"{settings.name} API",
        version=settings.version,
        description="NetSentry lab sensor API - local telemetry, detections and health.",
    )
    app.state.netsentry = state
    app.state.settings = settings
    app.state.started_at = time.time()

    # The runtime supplies its own service (the forecast loop feeds it); API-only
    # mode uses the same policy/DB, so proposals are always audited.
    existing = getattr(state, "prevention", None) if state is not None else None
    app.state.prevention = existing or PreventionService(settings)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:8501", "http://127.0.0.1:8501"],
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )

    # Optional bearer-token auth (NETSENTRY_API_TOKEN). When it is unset the old
    # behaviour stays - loopback-only for the lab. Health and docs stay public so
    # the docker healthcheck and Swagger work without a token.
    token = (settings.api.token or "").strip()
    if token:
        if len(token) < 16:
            log.warning(
                                 "NETSENTRY_API_TOKEN is only %d characters - use at least 16",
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

        log.info("API token auth ON - health and docs are public, everything else needs a token")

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
