"""Runtime data structures passed between capture -> features -> detection -> risk.

These dataclasses are separate from the DB models: they serve the in-memory
hot path (slots=True, no ORM overhead).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class PacketRecord:
    """Selected metadata of one parsed packet. The payload is never stored."""

    ts: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str                 # TCP | UDP | ICMP | OTHER
    length: int
    tcp_flags: str = ""
    direction: str = "other"      # outbound | inbound | internal | other
    iface: str = ""
    dns_qname: str | None = None
    dns_qtype: str | None = None
    http_method: str | None = None
    http_host: str | None = None
    tls_sni: str | None = None
    process_pid: int | None = None
    process_name: str | None = None

    @property
    def endpoint_out(self) -> str:
        return f"{self.src_ip}:{self.src_port}"

    @property
    def endpoint_in(self) -> str:
        return f"{self.dst_ip}:{self.dst_port}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts": self.ts,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "length": self.length,
            "direction": self.direction,
            "process_name": self.process_name,
            "dns_qname": self.dns_qname,
            "tls_sni": self.tls_sni,
        }


@dataclass(slots=True)
class FlowRecord:
    """Ek aggregated 5-tuple flow."""

    flow_id: str
    ts_start: float
    ts_end: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    packets: int = 0
    bytes_out: int = 0
    bytes_in: int = 0
    syn: int = 0
    ack: int = 0
    rst: int = 0
    fin: int = 0
    direction: str = "other"
    iface: str = ""
    process_pid: int | None = None
    process_name: str | None = None
    dns_qname: str | None = None
    dns_qtype: str | None = None
    http_host: str | None = None
    tls_sni: str | None = None
    app_protocol: str | None = None

    @property
    def duration_ms(self) -> float:
        return max(0.0, (self.ts_end - self.ts_start) * 1000.0)

    @property
    def total_bytes(self) -> int:
        return self.bytes_out + self.bytes_in

    def to_dict(self) -> dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "ts_start": self.ts_start,
            "ts_end": self.ts_end,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "packets": self.packets,
            "bytes_out": self.bytes_out,
            "bytes_in": self.bytes_in,
            "duration_ms": round(self.duration_ms, 2),
            "direction": self.direction,
            "process_pid": self.process_pid,
            "process_name": self.process_name,
            "dns_qname": self.dns_qname,
            "http_host": self.http_host,
            "tls_sni": self.tls_sni,
            "app_protocol": self.app_protocol,
        }


@dataclass(slots=True)
class SocketEntry:
    pid: int | None
    process_name: str | None
    laddr_ip: str
    laddr_port: int
    raddr_ip: str
    raddr_port: int
    protocol: str
    status: str = ""


@dataclass(slots=True)
class HostSample:
    ts: float
    pid: int
    process_name: str
    username: str | None
    cpu_percent: float
    memory_mb: float
    connections: int
    create_time: float | None = None
    exe: str | None = None


@dataclass(slots=True)
class RuleHit:
    """One trigger from the rule engine."""

    rule_id: str
    rule_name: str
    entity_type: str
    entity_key: str
    severity_hint: str
    tags: list[str]
    conditions_met: list[dict[str, Any]] = field(default_factory=list)
    window_seconds: int = 0
    description: str = ""
    mitigation_hint: str = ""
    score: float = 0.0


@dataclass(slots=True)
class FeatureSnapshot:
    entity_type: str
    entity_key: str
    window_seconds: int
    features: dict[str, float]
    event_count: int = 0
    ts: float = 0.0


@dataclass(slots=True)
class AlertDraft:
    ts: float
    rule_id: str
    rule_name: str
    entity_type: str
    entity_key: str
    severity: str
    risk_score: float
    rule_score: float
    anomaly_score: float
    forecast_score: float
    title: str
    explanation: str
    evidence: dict[str, Any]
    tags: list[str] = field(default_factory=list)
