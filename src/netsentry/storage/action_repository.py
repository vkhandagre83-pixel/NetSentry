"""Response action audit trail + approval queue persistence (Phase 3)."""

from __future__ import annotations

import time
from typing import Any, Sequence

from sqlalchemy import desc, func, select, update

from ..database import session_scope
from ..logging_setup import get_logger
from ..models import ActionRecord
from ..utils import dumps, loads

log = get_logger("storage.actions")

# States jo "action lag chuka hai" count hote hain (rate limit ke liye).
# In-flight states bhi count hote hain, warna ek hi action cap bypass kar sakta hai.
ACTIVE_STATES = ("executing", "executed", "simulated", "rolling_back")

# Claim ho chuke lekin abhi result save nahi hua states. Process crash ho jaye to
# row hamesha yahin atak jati hai - isliye inke liye timeout-based recovery hai.
IN_FLIGHT_STATES = ("executing", "rolling_back")


class ActionRepository:
    def create(self, fields: dict[str, Any]) -> int:
        try:
            with session_scope() as session:
                row = ActionRecord(
                    ts=float(fields.get("ts", time.time())),
                    entity_type=str(fields.get("entity_type", "source_ip")),
                    entity_key=str(fields.get("entity_key", "")),
                    risk_class=str(fields.get("risk_class", "")),
                    action=str(fields.get("action", "")),
                    tier=str(fields.get("tier", "")),
                    state=str(fields.get("state", "pending_approval")),
                    reversible=bool(fields.get("reversible", False)),
                    requires_approval=bool(fields.get("requires_approval", True)),
                    dry_run=bool(fields.get("dry_run", True)),
                    probability=float(fields.get("probability", 0.0)),
                    signals=int(fields.get("signals", 0)),
                    min_probability=float(fields.get("min_probability", 0.0)),
                    min_signals=int(fields.get("min_signals", 0)),
                    risk_score=fields.get("risk_score"),
                    alert_id=fields.get("alert_id"),
                    title=str(fields.get("title", "")),
                    reason=str(fields.get("reason", "")),
                    rationale=dumps(fields.get("rationale", [])),
                    plan=dumps(fields.get("plan", {})),
                    result=dumps(fields.get("result", {})),
                    source=str(fields.get("source", "manual")),
                    requested_by=str(fields.get("requested_by", "api")),
                    target_ip=fields.get("target_ip"),
                    target_pid=fields.get("target_pid"),
                    ttl_seconds=int(fields.get("ttl_seconds", 0)),
                    expires_at=fields.get("expires_at"),
                )
                session.add(row)
                session.flush()
                return int(row.id)
        except Exception as exc:  # pragma: no cover
            log.error("action write fail: %s", exc)
            return 0

    def update(self, action_id: int, **fields: Any) -> dict | None:
        json_fields = {"rationale", "plan", "result"}
        try:
            with session_scope() as session:
                row = session.get(ActionRecord, action_id)
                if row is None:
                    return None
                for key, value in fields.items():
                    if key in json_fields:
                        value = dumps(value)
                    setattr(row, key, value)
                session.flush()
                return self._to_dict(row)
        except Exception as exc:  # pragma: no cover
            log.error("action update fail: %s", exc)
            return None

    def claim(
        self,
        action_id: int,
        from_states: Sequence[str],
        to_state: str,
        **fields: Any,
    ) -> dict | None:
        """Atomically state badlo: `UPDATE ... WHERE id=? AND state IN (...)`.

        Yeh ek single UPDATE hai, isliye do parallel requests (double click,
        retry, do dashboard tabs) mein sirf ek hi jeet sakti hai - dusri ka
        rowcount 0 aata hai aur woh `None` paati hai. Execution se *pehle* claim
        hota hai, taaki koi action do baar execute na ho.
        """
        json_fields = {"rationale", "plan", "result"}
        values: dict[str, Any] = {"state": to_state}
        for key, value in fields.items():
            values[key] = dumps(value) if key in json_fields else value
        try:
            with session_scope() as session:
                result = session.execute(
                    update(ActionRecord)
                    .where(
                        ActionRecord.id == action_id,
                        ActionRecord.state.in_(list(from_states)),
                    )
                    .values(**values)
                    .execution_options(synchronize_session=False)
                )
                if not result.rowcount:
                    return None
                row = session.get(ActionRecord, action_id)
                return self._to_dict(row) if row else None
        except Exception as exc:  # pragma: no cover - DB failure
            log.error("action claim fail: %s", exc)
            return None

    def stale_in_flight(
        self, cutoff: float, states: Sequence[str] = IN_FLIGHT_STATES
    ) -> list[dict]:
        """In-flight rows jinka claim `cutoff` se purana hai (crash ke baad atke hue).

        Claim ka time `decided_at` hai (claim ke waqt likha jata hai); purane rows
        mein woh NULL ho sakta hai, isliye fallback `ts` hai.
        """
        claimed_at = func.coalesce(ActionRecord.decided_at, ActionRecord.ts)
        query = (
            select(ActionRecord)
            .where(ActionRecord.state.in_(list(states)), claimed_at <= cutoff)
            .order_by(ActionRecord.id)
        )
        with session_scope() as session:
            rows = session.execute(query).scalars().all()
        return [self._to_dict(row) for row in rows]

    def get(self, action_id: int) -> dict | None:
        with session_scope() as session:
            row = session.get(ActionRecord, action_id)
            return self._to_dict(row) if row else None

    def recent(self, limit: int = 100, state: str | None = None) -> list[dict]:
        query = select(ActionRecord).order_by(desc(ActionRecord.ts)).limit(limit)
        if state:
            query = query.where(ActionRecord.state == state)
        with session_scope() as session:
            rows = session.execute(query).scalars().all()
        return [self._to_dict(row) for row in rows]

    def find_recent(
        self,
        entity_key: str,
        action: str,
        within_seconds: float = 300.0,
        states: Sequence[str] = (
            "pending_approval",
            "executing",
            "executed",
            "simulated",
            "rolling_back",
        ),
    ) -> dict | None:
        cutoff = time.time() - within_seconds
        query = (
            select(ActionRecord)
            .where(
                ActionRecord.entity_key == entity_key,
                ActionRecord.action == action,
                ActionRecord.ts >= cutoff,
                ActionRecord.state.in_(list(states)),
            )
            .order_by(desc(ActionRecord.ts))
            .limit(1)
        )
        with session_scope() as session:
            row = session.execute(query).scalars().first()
        return self._to_dict(row) if row else None

    def count_since(self, since: float, states: Sequence[str] = ACTIVE_STATES) -> int:
        with session_scope() as session:
            return int(
                session.execute(
                    select(func.count())
                    .select_from(ActionRecord)
                    .where(ActionRecord.ts >= since, ActionRecord.state.in_(list(states)))
                ).scalar()
                or 0
            )

    def expired(self, now: float | None = None) -> list[dict]:
        now = time.time() if now is None else now
        query = select(ActionRecord).where(
            ActionRecord.state == "executed",
            ActionRecord.expires_at.is_not(None),
            ActionRecord.expires_at <= now,
        )
        with session_scope() as session:
            rows = session.execute(query).scalars().all()
        return [self._to_dict(row) for row in rows]

    def summary(self) -> dict[str, Any]:
        with session_scope() as session:
            rows = session.execute(
                select(ActionRecord.state, func.count()).group_by(ActionRecord.state)
            ).all()
            total = session.execute(select(func.count()).select_from(ActionRecord)).scalar() or 0
        by_state = {str(state): int(count) for state, count in rows}
        return {
            "total": int(total),
            "by_state": by_state,
            "pending": by_state.get("pending_approval", 0),
            "executed": by_state.get("executed", 0),
            "simulated": by_state.get("simulated", 0),
            "in_flight": by_state.get("executing", 0) + by_state.get("rolling_back", 0),
            "rolled_back": by_state.get("rolled_back", 0),
            "failed": by_state.get("failed", 0),
        }

    @staticmethod
    def _to_dict(row: ActionRecord) -> dict[str, Any]:
        return {
            "id": row.id,
            "ts": row.ts,
            "entity_type": row.entity_type,
            "entity_key": row.entity_key,
            "risk_class": row.risk_class,
            "action": row.action,
            "tier": row.tier,
            "state": row.state,
            "reversible": bool(row.reversible),
            "requires_approval": bool(row.requires_approval),
            "dry_run": bool(row.dry_run),
            "probability": row.probability,
            "signals": row.signals,
            "min_probability": row.min_probability,
            "min_signals": row.min_signals,
            "risk_score": row.risk_score,
            "alert_id": row.alert_id,
            "title": row.title,
            "reason": row.reason,
            "rationale": loads(row.rationale, []),
            "plan": loads(row.plan, {}),
            "result": loads(row.result, {}),
            "source": row.source,
            "requested_by": row.requested_by,
            "decided_by": row.decided_by,
            "decided_at": row.decided_at,
            "executed_at": row.executed_at,
            "rolled_back_at": row.rolled_back_at,
            "expires_at": row.expires_at,
            "target_ip": row.target_ip,
            "target_pid": row.target_pid,
            "ttl_seconds": row.ttl_seconds,
        }
