"""Flow / event endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Query

from ..storage.event_repository import EventRepository

router = APIRouter()
TAG = "events"

_repo = EventRepository()


@router.get("/events/flows")
def list_flows(
    limit: int = Query(100, ge=1, le=1000),
    src_ip: str | None = None,
    process_name: str | None = None,
    app_protocol: str | None = None,
) -> dict:
    rows = _repo.recent_flows(limit=limit, src_ip=src_ip, process_name=process_name, app_protocol=app_protocol)
    return {"count": len(rows), "flows": rows}


@router.get("/events/stats")
def flow_stats(minutes: int = Query(15, ge=1, le=1440)) -> dict:
    return _repo.flow_stats(minutes=minutes)


@router.get("/events/timeseries")
def flow_timeseries(minutes: int = Query(15, ge=1, le=240), buckets: int = Query(15, ge=5, le=120)) -> dict:
    return {"series": _repo.flows_timeseries(minutes=minutes, buckets=buckets)}


@router.get("/events/top-talkers")
def top_talkers(minutes: int = Query(15, ge=1, le=240), limit: int = Query(10, ge=1, le=50)) -> dict:
    return {"talkers": _repo.top_talkers(minutes=minutes, limit=limit)}


@router.get("/host/processes")
def host_processes(limit: int = Query(200, ge=1, le=1000)) -> dict:
    rows = _repo.recent_host_samples(limit=limit)
    return {"count": len(rows), "processes": rows}
