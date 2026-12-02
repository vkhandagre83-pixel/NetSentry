"""Forecast history: active/watchlist entries ka audit trail."""

from __future__ import annotations

import time
from typing import Sequence

from sqlalchemy import desc, select

from ..database import session_scope
from ..logging_setup import get_logger
from ..models import Forecast
from ..utils import dumps, iso_from_ts, loads

log = get_logger("storage.forecasts")


class ForecastRepository:
    def add_entries(self, ts: float, entries: Sequence[dict], horizon_minutes: int = 10) -> int:
        rows = [
            Forecast(
                ts=ts,
                entity_type=str(entry.get("entity_type", "source_ip")),
                entity_key=str(entry.get("entity_key", "")),
                risk_class=str(entry.get("risk_class", "")),
                probability=float(entry.get("probability", 0.0)),
                signals=int(entry.get("signals", 0)),
                min_probability=float(entry.get("min_probability", 0.0)),
                min_signals=int(entry.get("min_signals", 0)),
                status=str(entry.get("status", "below")),
                priority=float(entry.get("priority", 0.0)),
                horizon_minutes=int(horizon_minutes),
                evidence=dumps(
                    {
                        "signal_details": entry.get("signal_details", []),
                        "features": entry.get("features", {}),
                        "evidence_strength": entry.get("evidence_strength"),
                        "asset_sensitivity": entry.get("asset_sensitivity"),
                        "priority_inputs": entry.get("priority_inputs"),
                        "next_event": entry.get("next_event"),
                    }
                ),
            )
            for entry in entries
        ]
        if not rows:
            return 0
        try:
            with session_scope() as session:
                session.add_all(rows)
            return len(rows)
        except Exception as exc:  # pragma: no cover
            log.error("forecast write fail: %s", exc)
            return 0

    def recent(self, limit: int = 100) -> list[dict]:
        with session_scope() as session:
            rows = session.execute(select(Forecast).order_by(desc(Forecast.ts)).limit(limit)).scalars().all()
        return [self._to_dict(row) for row in rows]

    def latest_snapshot(self, within_seconds: int = 300) -> dict:
        """Sabse latest tick ka reconstructed payload (API-only mode ke liye)."""
        cutoff = time.time() - within_seconds
        with session_scope() as session:
            rows = (
                session.execute(
                    select(Forecast).where(Forecast.ts >= cutoff).order_by(desc(Forecast.ts)).limit(400)
                )
                .scalars()
                .all()
            )
        if not rows:
            return {"active": [], "watchlist": [], "generated_at": None}
        latest_ts = max(row.ts for row in rows)
        snapshot_rows = [row for row in rows if abs(row.ts - latest_ts) < 0.001]
        active = [self._to_dict(row) for row in snapshot_rows if row.status == "active"]
        watchlist = [self._to_dict(row) for row in snapshot_rows if row.status == "watchlist"]
        active.sort(key=lambda item: item["priority"], reverse=True)
        watchlist.sort(key=lambda item: item["probability"], reverse=True)

        return {
            "generated_at": iso_from_ts(latest_ts),
            "active": active,
            "watchlist": watchlist,
            "primary_risk": active[0] if active else None,
        }

    @staticmethod
    def _to_dict(row: Forecast) -> dict:
        return {
            "ts": row.ts,
            "entity_type": row.entity_type,
            "entity_key": row.entity_key,
            "risk_class": row.risk_class,
            "probability": row.probability,
            "signals": row.signals,
            "min_probability": row.min_probability,
            "min_signals": row.min_signals,
            "status": row.status,
            "priority": row.priority,
            "horizon_minutes": row.horizon_minutes,
            "evidence": loads(row.evidence, {}),
        }
