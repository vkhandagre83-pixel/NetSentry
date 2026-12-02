"""Alert persistence, listing and acknowledgement."""

from __future__ import annotations

from typing import Sequence

from sqlalchemy import desc, func, select

from ..database import session_scope
from ..logging_setup import get_logger
from ..models import Alert
from ..schemas import AlertDraft
from ..utils import dumps, loads, now_ts

log = get_logger("storage.alerts")

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}


class AlertRepository:
    def add_alerts(self, drafts: Sequence[AlertDraft]) -> list[int]:
        if not drafts:
            return []
        ids: list[int] = []
        try:
            with session_scope() as session:
                for draft in drafts:
                    row = Alert(
                        ts=draft.ts,
                        rule_id=draft.rule_id,
                        rule_name=draft.rule_name,
                        entity_type=draft.entity_type,
                        entity_key=draft.entity_key,
                        severity=draft.severity,
                        risk_score=draft.risk_score,
                        rule_score=draft.rule_score,
                        anomaly_score=draft.anomaly_score,
                        forecast_score=draft.forecast_score,
                        title=draft.title,
                        explanation=draft.explanation,
                        evidence=dumps(draft.evidence),
                        tags=",".join(draft.tags),
                        status="open",
                    )
                    session.add(row)
                    session.flush()
                    ids.append(int(row.id))
            return ids
        except Exception as exc:  # pragma: no cover
            log.error("alert write fail: %s", exc)
            return ids

    def recent(
        self,
        limit: int = 100,
        severity: str | None = None,
        status: str | None = None,
        min_risk: float | None = None,
    ) -> list[dict]:
        query = select(Alert).order_by(desc(Alert.ts)).limit(limit)
        if severity:
            query = query.where(Alert.severity == severity)
        if status:
            query = query.where(Alert.status == status)
        if min_risk is not None:
            query = query.where(Alert.risk_score >= min_risk)
        with session_scope() as session:
            rows = session.execute(query).scalars().all()
        return [self._to_dict(row) for row in rows]

    def get(self, alert_id: int) -> dict | None:
        with session_scope() as session:
            row = session.get(Alert, alert_id)
            return self._to_dict(row) if row else None

    def acknowledge(self, alert_id: int) -> bool:
        try:
            with session_scope() as session:
                row = session.get(Alert, alert_id)
                if row is None:
                    return False
                row.status = "acknowledged"
                row.acknowledged_at = now_ts()
                return True
        except Exception as exc:  # pragma: no cover
            log.error("ack fail: %s", exc)
            return False

    def summary(self) -> dict:
        with session_scope() as session:
            rows = session.execute(
                select(Alert.severity, func.count()).group_by(Alert.severity)
            ).all()
            open_count = session.execute(
                select(func.count()).select_from(Alert).where(Alert.status == "open")
            ).scalar() or 0
            total = session.execute(select(func.count()).select_from(Alert)).scalar() or 0
            latest = session.execute(
                select(func.max(Alert.risk_score))
            ).scalar() or 0.0
        by_severity = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        for severity, count in rows:
            by_severity[str(severity)] = int(count)
        return {
            "total": int(total),
            "open": int(open_count),
            "by_severity": by_severity,
            "highest_risk": round(float(latest), 2),
        }

    def timeline(self, minutes: int = 30, buckets: int = 30) -> list[dict]:
        import time

        now = time.time()
        start = now - minutes * 60
        bucket_seconds = max(1, int((minutes * 60) / max(1, buckets)))
        with session_scope() as session:
            rows = session.execute(
                select(Alert.ts, Alert.severity).where(Alert.ts >= start)
            ).all()

        series = [
            {"bucket": i, "low": 0, "medium": 0, "high": 0, "critical": 0} for i in range(buckets)
        ]
        for ts, severity in rows:
            idx = int((float(ts) - start) // bucket_seconds)
            if 0 <= idx < buckets:
                series[idx][str(severity)] = series[idx].get(str(severity), 0) + 1
        for i, item in enumerate(series):
            item["label"] = f"-{minutes - int(i * bucket_seconds / 60)}m"
        return series

    def top_rules(self, limit: int = 8) -> list[dict]:
        with session_scope() as session:
            rows = session.execute(
                select(Alert.rule_id, Alert.rule_name, func.count().label("count"))
                .group_by(Alert.rule_id, Alert.rule_name)
                .order_by(desc("count"))
                .limit(limit)
            ).all()
        return [{"rule_id": row[0], "rule_name": row[1], "count": int(row[2])} for row in rows]

    @staticmethod
    def _to_dict(row: Alert) -> dict:
        return {
            "id": row.id,
            "ts": row.ts,
            "rule_id": row.rule_id,
            "rule_name": row.rule_name,
            "entity_type": row.entity_type,
            "entity_key": row.entity_key,
            "severity": row.severity,
            "risk_score": row.risk_score,
            "rule_score": row.rule_score,
            "anomaly_score": row.anomaly_score,
            "forecast_score": row.forecast_score,
            "title": row.title,
            "explanation": row.explanation,
            "evidence": loads(row.evidence, {}),
            "tags": [tag for tag in (row.tags or "").split(",") if tag],
            "status": row.status,
            "acknowledged_at": row.acknowledged_at,
        }
