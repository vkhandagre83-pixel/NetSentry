"""Turn a PacketRecord into a compact observation dict for the feature engine.

Derived booleans/classes are created here (auth port?, admin port?, syn?) so that
feature computation stays fast.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

AUTH_PORTS = {21, 22, 23, 445, 3389, 5985, 5986, 5900, 3306, 5432}
ADMIN_PORTS = {135, 139, 445, 3389, 5985, 5986}


@dataclass(slots=True)
class Observation:
    ts: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str
    length: int
    direction: str
    flags: str
    dns_qname: str | None
    pid: int | None
    process_name: str | None
    is_syn: bool
    is_ack: bool
    is_rst: bool
    is_fin: bool
    is_auth_port: bool
    is_admin_port: bool


def normalize_packet(record: Any) -> Observation:
    flags = record.tcp_flags or ""
    dst_port = int(record.dst_port or 0)
    return Observation(
        ts=float(record.ts),
        src_ip=record.src_ip,
        dst_ip=record.dst_ip,
        src_port=int(record.src_port or 0),
        dst_port=dst_port,
        proto=record.protocol,
        length=int(record.length or 0),
        direction=record.direction,
        flags=flags,
        dns_qname=record.dns_qname,
        pid=record.process_pid,
        process_name=record.process_name,
        is_syn="S" in flags and "A" not in flags,
        is_ack="A" in flags,
        is_rst="R" in flags,
        is_fin="F" in flags,
        is_auth_port=dst_port in AUTH_PORTS,
        is_admin_port=dst_port in ADMIN_PORTS,
    )
