"""SQLAlchemy models. SQLite by default, WAL enabled for concurrent readers."""

from __future__ import annotations

from sqlalchemy import Boolean, Float, Index, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Flow(Base):
    """Aggregated network flow (5-tuple)."""

    __tablename__ = "flows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    flow_id: Mapped[str] = mapped_column(String(64), index=True)
    ts_start: Mapped[float] = mapped_column(Float, index=True)
    ts_end: Mapped[float] = mapped_column(Float, index=True)
    src_ip: Mapped[str] = mapped_column(String(64), index=True)
    dst_ip: Mapped[str] = mapped_column(String(64), index=True)
    src_port: Mapped[int] = mapped_column(Integer)
    dst_port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(12))
    packets: Mapped[int] = mapped_column(Integer, default=0)
    bytes_out: Mapped[int] = mapped_column(Integer, default=0)
    bytes_in: Mapped[int] = mapped_column(Integer, default=0)
    syn: Mapped[int] = mapped_column(Integer, default=0)
    ack: Mapped[int] = mapped_column(Integer, default=0)
    rst: Mapped[int] = mapped_column(Integer, default=0)
    fin: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0)
    direction: Mapped[str] = mapped_column(String(12), default="other")
    iface: Mapped[str] = mapped_column(String(120), default="")
    process_pid: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    process_name: Mapped[str | None] = mapped_column(String(160), nullable=True)
    dns_qname: Mapped[str | None] = mapped_column(String(512), nullable=True)
    dns_qtype: Mapped[str | None] = mapped_column(String(24), nullable=True)
    http_host: Mapped[str | None] = mapped_column(String(256), nullable=True)
    tls_sni: Mapped[str | None] = mapped_column(String(256), nullable=True)
    app_protocol: Mapped[str | None] = mapped_column(String(32), nullable=True)

    __table_args__ = (Index("ix_flows_ts_src", "ts_start", "src_ip"),)


class Alert(Base):
    """Explainable detection alert."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[float] = mapped_column(Float, index=True)
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    rule_name: Mapped[str] = mapped_column(String(200))
    entity_type: Mapped[str] = mapped_column(String(32), index=True)
    entity_key: Mapped[str] = mapped_column(String(160), index=True)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    rule_score: Mapped[float] = mapped_column(Float, default=0.0)
    anomaly_score: Mapped[float] = mapped_column(Float, default=0.0)
    forecast_score: Mapped[float] = mapped_column(Float, default=0.0)
    title: Mapped[str] = mapped_column(String(300))
    explanation: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[str] = mapped_column(Text, default="{}")
    tags: Mapped[str] = mapped_column(String(300), default="")
    status: Mapped[str] = mapped_column(String(24), default="open", index=True)
    acknowledged_at: Mapped[float | None] = mapped_column(Float, nullable=True)

    __table_args__ = (Index("ix_alerts_ts_sev", "ts", "severity"),)


class HostSampleRow(Base):
    """Periodic per-process host telemetry sample."""

    __tablename__ = "host_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[float] = mapped_column(Float, index=True)
    pid: Mapped[int] = mapped_column(Integer, index=True)
    process_name: Mapped[str] = mapped_column(String(160))
    username: Mapped[str | None] = mapped_column(String(120), nullable=True)
    cpu_percent: Mapped[float] = mapped_column(Float, default=0.0)
    memory_mb: Mapped[float] = mapped_column(Float, default=0.0)
    connections: Mapped[int] = mapped_column(Integer, default=0)


class Forecast(Base):
    """Ek forecast entry: (entity, risk class) ka probability + status."""

    __tablename__ = "forecasts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[float] = mapped_column(Float, index=True)
    entity_type: Mapped[str] = mapped_column(String(32), default="source_ip")
    entity_key: Mapped[str] = mapped_column(String(160), index=True)
    risk_class: Mapped[str] = mapped_column(String(48), index=True)
    probability: Mapped[float] = mapped_column(Float, default=0.0)
    signals: Mapped[int] = mapped_column(Integer, default=0)
    min_probability: Mapped[float] = mapped_column(Float, default=0.0)
    min_signals: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(16), default="below", index=True)
    priority: Mapped[float] = mapped_column(Float, default=0.0)
    horizon_minutes: Mapped[int] = mapped_column(Integer, default=10)
    evidence: Mapped[str] = mapped_column(Text, default="{}")


class ActionRecord(Base):
    """Prevention action ka audit trail + approval queue entry (Phase 3).

    Har row ek proposed response action hai. `state` state machine chalata hai
    (pending_approval -> executed/simulated -> rolled_back), aur `plan`/`result`
    mein exact commands + unka output rehta hai - isliye har action reproducible
    aur auditable hai.
    """

    __tablename__ = "actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[float] = mapped_column(Float, index=True)
    entity_type: Mapped[str] = mapped_column(String(32), default="source_ip")
    entity_key: Mapped[str] = mapped_column(String(160), index=True)
    risk_class: Mapped[str] = mapped_column(String(48), default="")
    action: Mapped[str] = mapped_column(String(48), index=True)
    tier: Mapped[str] = mapped_column(String(16), default="")
    state: Mapped[str] = mapped_column(String(24), default="pending_approval", index=True)
    reversible: Mapped[bool] = mapped_column(Boolean, default=True)
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=True)
    dry_run: Mapped[bool] = mapped_column(Boolean, default=True)
    probability: Mapped[float] = mapped_column(Float, default=0.0)
    signals: Mapped[int] = mapped_column(Integer, default=0)
    min_probability: Mapped[float] = mapped_column(Float, default=0.0)
    min_signals: Mapped[int] = mapped_column(Integer, default=0)
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    alert_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    title: Mapped[str] = mapped_column(String(300), default="")
    reason: Mapped[str] = mapped_column(Text, default="")
    rationale: Mapped[str] = mapped_column(Text, default="[]")
    plan: Mapped[str] = mapped_column(Text, default="{}")
    result: Mapped[str] = mapped_column(Text, default="{}")
    source: Mapped[str] = mapped_column(String(24), default="manual")
    requested_by: Mapped[str] = mapped_column(String(64), default="api")
    decided_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    decided_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    executed_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    rolled_back_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    expires_at: Mapped[float | None] = mapped_column(Float, nullable=True, index=True)
    target_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    target_pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ttl_seconds: Mapped[int] = mapped_column(Integer, default=900)


class HealthSnapshot(Base):
    """Capture/queue/detection health over time."""

    __tablename__ = "health_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[float] = mapped_column(Float, index=True)
    mode: Mapped[str] = mapped_column(String(24), default="monitor-only")
    interface: Mapped[str] = mapped_column(String(160), default="")
    packets_seen: Mapped[int] = mapped_column(Integer, default=0)
    flows_seen: Mapped[int] = mapped_column(Integer, default=0)
    alerts_raised: Mapped[int] = mapped_column(Integer, default=0)
    queue_depth: Mapped[int] = mapped_column(Integer, default=0)
    queue_dropped: Mapped[int] = mapped_column(Integer, default=0)
    capture_errors: Mapped[int] = mapped_column(Integer, default=0)
    packets_per_second: Mapped[float] = mapped_column(Float, default=0.0)
    cpu_percent: Mapped[float] = mapped_column(Float, default=0.0)
    memory_percent: Mapped[float] = mapped_column(Float, default=0.0)
