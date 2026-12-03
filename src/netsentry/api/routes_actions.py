"""Prevention / response endpoints (Phase 3): propose, approve, reject, rollback.

Payload ka bada hissa `config/prevention_policy.yaml` se aata hai, taaki policy
badalne ke liye code change na karna pade.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from ..prevention.service import PreventionService

router = APIRouter()
TAG = "actions"


def _service(request: Request) -> PreventionService:
    service = getattr(request.app.state, "prevention", None)
    if service is None:  # pragma: no cover - create_app hamesha set karta hai
        service = PreventionService(request.app.state.settings)
        request.app.state.prevention = service
    return service


class ProposalBody(BaseModel):
    entity_type: str = "source_ip"
    entity_key: str = Field(min_length=1, max_length=160)
    risk_class: str = Field(min_length=1, max_length=48)
    probability: float = Field(ge=0.0, le=1.0)
    signals: int = Field(default=0, ge=0, le=1000)
    action: str | None = None
    alert_id: int | None = None
    risk_score: float | None = None
    target_pid: int | None = None
    actor: str = "api"
    source: str = "manual"


class DecisionBody(BaseModel):
    actor: str = "api"
    note: str = ""


def _raise(result: dict[str, Any]) -> None:
    code = result.get("code")
    status = 404 if code == "not_found" else 409
    raise HTTPException(status_code=status, detail=result.get("detail") or "action fail")


@router.get("/actions")
def actions(request: Request) -> dict:
    return _service(request).status()


@router.get("/actions/policy")
def policy(request: Request) -> dict:
    return _service(request).policy_payload()


@router.post("/actions/propose")
def propose(body: ProposalBody, request: Request) -> dict:
    service = _service(request)
    return service.propose(
        entity_type=body.entity_type,
        entity_key=body.entity_key,
        risk_class=body.risk_class,
        probability=body.probability,
        signals=body.signals,
        action=body.action,
        alert_id=body.alert_id,
        risk_score=body.risk_score,
        target_pid=body.target_pid,
        actor=body.actor,
        source=body.source,
    )


@router.get("/actions/{action_id}")
def get_action(action_id: int, request: Request) -> dict:
    row = _service(request).action(action_id)
    if row is None:
        raise HTTPException(status_code=404, detail="action nahi mila")
    return row


@router.post("/actions/{action_id}/approve")
def approve(action_id: int, request: Request, body: DecisionBody | None = None) -> dict:
    actor = body.actor if body else "api"
    result = _service(request).approve(action_id, actor=actor)
    if not result.get("ok"):
        _raise(result)
    return result


@router.post("/actions/{action_id}/reject")
def reject(action_id: int, request: Request, body: DecisionBody | None = None) -> dict:
    actor = body.actor if body else "api"
    note = body.note if body else ""
    result = _service(request).reject(action_id, actor=actor, note=note)
    if not result.get("ok"):
        _raise(result)
    return result


@router.post("/actions/{action_id}/rollback")
def rollback(action_id: int, request: Request, body: DecisionBody | None = None) -> dict:
    actor = body.actor if body else "api"
    note = body.note if body else ""
    result = _service(request).rollback(action_id, actor=actor, note=note)
    if not result.get("ok"):
        _raise(result)
    return result
