"""Alert endpoints."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from ..storage.alert_repository import AlertRepository

router = APIRouter()
TAG = "alerts"

_repo = AlertRepository()


@router.get("/alerts")
def list_alerts(
    limit: int = Query(100, ge=1, le=1000),
    severity: str | None = None,
    status: str | None = None,
    min_risk: float | None = None,
) -> dict:
    rows = _repo.recent(limit=limit, severity=severity, status=status, min_risk=min_risk)
    return {"count": len(rows), "alerts": rows}


@router.get("/alerts/summary")
def alerts_summary() -> dict:
    return _repo.summary()


@router.get("/alerts/timeline")
def alerts_timeline(minutes: int = Query(30, ge=1, le=1440), buckets: int = Query(30, ge=5, le=120)) -> dict:
    return {"series": _repo.timeline(minutes=minutes, buckets=buckets)}


@router.get("/alerts/top-rules")
def alerts_top_rules(limit: int = Query(8, ge=1, le=50)) -> dict:
    return {"rules": _repo.top_rules(limit=limit)}


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: int) -> dict:
    row = _repo.get(alert_id)
    if row is None:
        raise HTTPException(status_code=404, detail="alert nahi mila")
    return row


@router.post("/alerts/{alert_id}/ack")
def acknowledge_alert(alert_id: int) -> dict:
    ok = _repo.acknowledge(alert_id)
    if not ok:
        raise HTTPException(status_code=404, detail="alert nahi mila")
    return {"alert_id": alert_id, "status": "acknowledged"}
