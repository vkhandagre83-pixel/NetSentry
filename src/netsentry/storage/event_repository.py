"""Flow, host-sample and health persistence with batched writes."""

from __future__ import annotations

from typing import Iterable, Sequence

from sqlalchemy import desc, func, select

from ..database import session_scope
from ..logging_setup import get_logger
from ..models import Flow, HealthSnapshot, HostSampleRow
from ..schemas import FlowRecord

log = get_logger("storage.events")


class EventRepository:
    def __init__(self, batch_size: int = 200) -> None:
        self.batch_size = batch_size

    # ----------------------------------------------------------------- flows --
    def add_flows(self, flows: Sequence[FlowRecord]) -> int:
        if not flows:
            return 0
        rows = [
            Flow(
                flow_id=flow.flow_id,
                ts_start=flow.ts_start,
                ts_end=flow.ts_end,
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                src_port=flow.src_port,
                dst_port=flow.dst_port,
                protocol=flow.protocol,
                packets=flow.packets,
                bytes_out=flow.bytes_out,
                bytes_in=flow.bytes_in,
                syn=flow.syn,
                ack=flow.ack,
                rst=flow.rst,
                fin=flow.fin,
                duration_ms=flow.duration_ms,
                direction=flow.direction,
                iface=flow.iface or "",
                process_pid=flow.process_pid,
                process_name=flow.process_name,
                dns_qname=flow.dns_qname,
                dns_qtype=flow.dns_qtype,
                http_host=flow.http_host,
                tls_sni=flow.tls_sni,
                app_protocol=flow.app_protocol,
            )
            for flow in flows
        ]
        try:
            with session_scope() as session:
                session.add_all(rows)
            return len(rows)
        except Exception as exc:  # pragma: no cover
            log.error("flow write fail: %s", exc)
            return 0

    def recent_flows(
        self,
        limit: int = 100,
        src_ip: str | None = None,
        process_name: str | None = None,
        app_protocol: str | None = None,
    ) -> list[dict]:
        query = select(Flow).order_by(desc(Flow.ts_end)).limit(limit)
        if src_ip:
            query = query.where(Flow.src_ip == src_ip)
        if process_name:
            query = query.where(Flow.process_name == process_name)
        if app_protocol:
            query = query.where(Flow.app_protocol == app_protocol)
        with session_scope() as session:
            rows = session.execute(query).scalars().all()
        return [self._flow_dict(row) for row in rows]

    @staticmethod
    def _flow_dict(row: Flow) -> dict:
        return {
            "id": row.id,
            "flow_id": row.flow_id,
            "ts_start": row.ts_start,
            "ts_end": row.ts_end,
            "src_ip": row.src_ip,
            "dst_ip": row.dst_ip,
            "src_port": row.src_port,
            "dst_port": row.dst_port,
            "protocol": row.protocol,
            "packets": row.packets,
            "bytes_out": row.bytes_out,
            "bytes_in": row.bytes_in,
            "duration_ms": round(row.duration_ms or 0.0, 2),
            "direction": row.direction,
            "process_pid": row.process_pid,
            "process_name": row.process_name,
            "dns_qname": row.dns_qname,
            "http_host": row.http_host,
            "tls_sni": row.tls_sni,
            "app_protocol": row.app_protocol,
            "iface": row.iface,
        }

    # ------------------------------------------------------------- aggregate --
    def flow_stats(self, minutes: int = 15) -> dict:
        import time

        cutoff = time.time() - minutes * 60
        with session_scope() as session:
            total = session.execute(
                select(func.count()).select_from(Flow).where(Flow.ts_end >= cutoff)
            ).scalar() or 0
            outbound = session.execute(
                select(func.coalesce(func.sum(Flow.bytes_out), 0)).where(Flow.ts_end >= cutoff)
            ).scalar() or 0
            inbound = session.execute(
                select(func.coalesce(func.sum(Flow.bytes_in), 0)).where(Flow.ts_end >= cutoff)
            ).scalar() or 0
            unique_src = session.execute(
                select(func.count(func.distinct(Flow.src_ip))).where(Flow.ts_end >= cutoff)
            ).scalar() or 0
            unique_dst = session.execute(
                select(func.count(func.distinct(Flow.dst_ip))).where(Flow.ts_end >= cutoff)
            ).scalar() or 0
        return {
            "window_minutes": minutes,
            "flows": int(total),
            "bytes_out": int(outbound),
            "bytes_in": int(inbound),
            "unique_sources": int(unique_src),
            "unique_destinations": int(unique_dst),
        }

    def flows_timeseries(self, minutes: int = 15, buckets: int = 15) -> list[dict]:
        """Minute-wise flow counts (dashboard chart)."""
        import time

        now = time.time()
        start = now - minutes * 60
        bucket_seconds = max(1, int((minutes * 60) / max(1, buckets)))
        with session_scope() as session:
            rows = session.execute(
                select(Flow.ts_end, Flow.bytes_out, Flow.bytes_in).where(Flow.ts_end >= start)
            ).all()

        series = [{"bucket": i, "flows": 0, "bytes_out": 0, "bytes_in": 0} for i in range(buckets)]
        for ts_end, bytes_out, bytes_in in rows:
            idx = int((float(ts_end) - start) // bucket_seconds)
            if 0 <= idx < buckets:
                series[idx]["flows"] += 1
                series[idx]["bytes_out"] += int(bytes_out or 0)
                series[idx]["bytes_in"] += int(bytes_in or 0)
        for i, item in enumerate(series):
            item["label"] = f"-{minutes - int(i * bucket_seconds / 60)}m"
        return series

    def top_talkers(self, minutes: int = 15, limit: int = 10) -> list[dict]:
        import time

        cutoff = time.time() - minutes * 60
        with session_scope() as session:
            rows = session.execute(
                select(
                    Flow.src_ip,
                    func.count().label("flows"),
                    func.coalesce(func.sum(Flow.bytes_out), 0).label("bytes_out"),
                    func.coalesce(func.sum(Flow.bytes_in), 0).label("bytes_in"),
                )
                .where(Flow.ts_end >= cutoff)
                .group_by(Flow.src_ip)
                .order_by(desc("flows"))
                .limit(limit)
            ).all()
        return [
            {
                "src_ip": row[0],
                "flows": int(row[1]),
                "bytes_out": int(row[2]),
                "bytes_in": int(row[3]),
            }
            for row in rows
        ]

    # ----------------------------------------------------------- host samples --
    def add_host_samples(self, rows: Iterable[HostSampleRow]) -> int:
        rows = list(rows)
        if not rows:
            return 0
        try:
            with session_scope() as session:
                session.add_all(rows)
            return len(rows)
        except Exception as exc:  # pragma: no cover
            log.error("host sample write fail: %s", exc)
            return 0

    def recent_host_samples(self, limit: int = 200) -> list[dict]:
        with session_scope() as session:
            latest_ts = session.execute(select(func.max(HostSampleRow.ts))).scalar()
            if latest_ts is None:
                return []
            rows = session.execute(
                select(HostSampleRow)
                .where(HostSampleRow.ts == latest_ts)
                .order_by(desc(HostSampleRow.cpu_percent))
                .limit(limit)
            ).scalars().all()
        return [
            {
                "ts": row.ts,
                "pid": row.pid,
                "process_name": row.process_name,
                "username": row.username,
                "cpu_percent": row.cpu_percent,
                "memory_mb": row.memory_mb,
                "connections": row.connections,
            }
            for row in rows
        ]

    # ----------------------------------------------------------------- health --
    def add_health_snapshot(self, payload: dict) -> None:
        try:
            with session_scope() as session:
                session.add(
                    HealthSnapshot(
                        ts=payload.get("ts", 0.0),
                        mode=str(payload.get("mode", "monitor-only")),
                        interface=str(payload.get("interface", "")),
                        packets_seen=int(payload.get("packets_seen", 0)),
                        flows_seen=int(payload.get("flows_seen", 0)),
                        alerts_raised=int(payload.get("alerts_raised", 0)),
                        queue_depth=int(payload.get("queue_depth", 0)),
                        queue_dropped=int(payload.get("queue_dropped", 0)),
                        capture_errors=int(payload.get("capture_errors", 0)),
                        packets_per_second=float(payload.get("packets_per_second", 0.0)),
                        cpu_percent=float(payload.get("cpu_percent", 0.0)),
                        memory_percent=float(payload.get("memory_percent", 0.0)),
                    )
                )
        except Exception as exc:  # pragma: no cover
            log.debug("health snapshot write fail: %s", exc)

    def recent_health(self, limit: int = 60) -> list[dict]:
        with session_scope() as session:
            rows = session.execute(
                select(HealthSnapshot).order_by(desc(HealthSnapshot.ts)).limit(limit)
            ).scalars().all()
        return [
            {
                "ts": row.ts,
                "mode": row.mode,
                "interface": row.interface,
                "packets_seen": row.packets_seen,
                "flows_seen": row.flows_seen,
                "alerts_raised": row.alerts_raised,
                "queue_depth": row.queue_depth,
                "queue_dropped": row.queue_dropped,
                "capture_errors": row.capture_errors,
                "packets_per_second": row.packets_per_second,
                "cpu_percent": row.cpu_percent,
                "memory_percent": row.memory_percent,
            }
            for row in rows
        ]

    # ---------------------------------------------------------------- retention --
    def purge_old(self, retention_days: int) -> int:
        import time

        cutoff = time.time() - retention_days * 86400
        removed = 0
        try:
            with session_scope() as session:
                removed += session.query(Flow).filter(Flow.ts_end < cutoff).delete()
                removed += session.query(HealthSnapshot).filter(HealthSnapshot.ts < cutoff).delete()
                removed += session.query(HostSampleRow).filter(HostSampleRow.ts < cutoff).delete()
        except Exception as exc:  # pragma: no cover
            log.debug("purge fail: %s", exc)
        return removed
