"""Group packets into bidirectional flows and emit them on idle/expiry.

Flow key canonical hota hai (endpoints sorted), isliye request aur reply ek hi
flow mein aate hain. bytes_out/bytes_in local-IP direction se decide hote hain.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Iterable

from ..logging_setup import get_logger
from ..schemas import FlowRecord, PacketRecord
from ..utils import now_ts

log = get_logger("capture.flows")

APP_PORTS = {
    53: "dns",
    80: "http",
    443: "tls",
    22: "ssh",
    23: "telnet",
    445: "smb",
    139: "netbios",
    3389: "rdp",
    5985: "winrm",
    5900: "vnc",
    3306: "mysql",
    5432: "postgres",
    6379: "redis",
    8080: "http-alt",
}


@dataclass(slots=True)
class _FlowState:
    key: tuple
    proto: str
    first_ts: float
    last_ts: float
    endpoint_a: tuple[str, int]
    endpoint_b: tuple[str, int]
    initiator: tuple[str, int]
    a_to_b_bytes: int = 0
    b_to_a_bytes: int = 0
    packets: int = 0
    syn: int = 0
    ack: int = 0
    rst: int = 0
    fin: int = 0
    direction: str = "other"
    iface: str = ""
    pid: int | None = None
    process_name: str | None = None
    dns_qname: str | None = None
    dns_qtype: str | None = None
    http_host: str | None = None
    tls_sni: str | None = None
    app_protocol: str | None = None
    tags: set[str] = field(default_factory=set)


class FlowAggregator:
    def __init__(
        self,
        idle_timeout_seconds: int = 30,
        max_duration_seconds: int = 300,
        max_flows: int = 50000,
    ) -> None:
        self.idle_timeout = float(idle_timeout_seconds)
        self.max_duration = float(max_duration_seconds)
        self.max_flows = int(max_flows)
        self._flows: dict[tuple, _FlowState] = {}
        self._evicted = 0

    # ------------------------------------------------------------------ add --
    @staticmethod
    def make_key(
        src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: str
    ) -> tuple:
        """Canonical flow key - request aur reply packets ek hi key par aate hain."""
        a = (src_ip, int(src_port))
        b = (dst_ip, int(dst_port))
        canonical = tuple(sorted([a, b]))
        return (canonical[0], canonical[1], protocol)

    def add(self, rec: PacketRecord) -> list[FlowRecord]:
        """Ek packet ingest karo; jo flows close hue unhe return karo."""
        a = (rec.src_ip, rec.src_port)
        b = (rec.dst_ip, rec.dst_port)
        canonical = tuple(sorted([a, b]))
        key = (canonical[0], canonical[1], rec.protocol)

        state = self._flows.get(key)
        evicted: list[FlowRecord] = []
        if state is None:
            state = _FlowState(
                key=key,
                proto=rec.protocol,
                first_ts=rec.ts,
                last_ts=rec.ts,
                endpoint_a=canonical[0],
                endpoint_b=canonical[1],
                initiator=a,
                direction=rec.direction,
                iface=rec.iface,
            )
            self._flows[key] = state
            if len(self._flows) > self.max_flows:
                self._evicted += 1
                oldest = self._evict_oldest()
                if oldest is not None:
                    # Evicted flow bhi emit hota hai, warna uske bytes/packets
                    # chup-chaap kho jaate the (sirf counter badhta tha).
                    evicted.append(oldest)

        state.last_ts = max(state.last_ts, rec.ts)
        state.packets += 1
        state.a_to_b_bytes += rec.length if a == state.endpoint_a else 0
        state.b_to_a_bytes += rec.length if a == state.endpoint_b else 0

        flags = rec.tcp_flags
        if "S" in flags:
            state.syn += 1
        if "A" in flags:
            state.ack += 1
        if "R" in flags:
            state.rst += 1
        if "F" in flags:
            state.fin += 1

        if state.pid is None and rec.process_pid is not None:
            state.pid = rec.process_pid
            state.process_name = rec.process_name
        if rec.dns_qname and not state.dns_qname:
            state.dns_qname = rec.dns_qname
            state.dns_qtype = rec.dns_qtype
        if rec.http_host and not state.http_host:
            state.http_host = rec.http_host
        if rec.tls_sni and not state.tls_sni:
            state.tls_sni = rec.tls_sni
        if not state.app_protocol:
            state.app_protocol = self._app_protocol(rec, state)

        # TCP teardown -> turant close
        if rec.protocol == "TCP" and (state.rst > 0 or state.fin >= 2):
            return evicted + [self._close(key, state)]
        return evicted

    def _app_protocol(self, rec: PacketRecord, state: _FlowState) -> str | None:
        for port in (rec.dst_port, rec.src_port):
            if port in APP_PORTS:
                return APP_PORTS[port]
        if rec.http_method:
            return "http"
        if rec.tls_sni:
            return "tls"
        return None

    def _evict_oldest(self) -> FlowRecord | None:
        """Sabse purana flow hatao aur uska record return karo (data loss se bachne ke liye)."""
        if not self._flows:
            return None
        oldest_key = min(self._flows, key=lambda k: self._flows[k].last_ts)
        state = self._flows.get(oldest_key)
        if state is None:
            return None
        return self._close(oldest_key, state)

    # ----------------------------------------------------------------- flush --
    def sweep(self, ts: float | None = None) -> list[FlowRecord]:
        """Idle ya max-duration cross karne wale flows close karo."""
        ts = ts or now_ts()
        closed: list[FlowRecord] = []
        for key, state in list(self._flows.items()):
            idle = ts - state.last_ts
            age = ts - state.first_ts
            if idle >= self.idle_timeout or age >= self.max_duration:
                closed.append(self._close(key, state))
        return closed

    def drain(self) -> list[FlowRecord]:
        return [self._close(key, state) for key, state in list(self._flows.items())]

    @property
    def active_count(self) -> int:
        return len(self._flows)

    @property
    def evicted(self) -> int:
        return self._evicted

    # ------------------------------------------------------------------ emit --
    def _close(self, key: tuple, state: _FlowState) -> FlowRecord:
        self._flows.pop(key, None)

        # bytes_out/in ka matlab: local host ne kitna bheja / kitna receive kiya
        a_is_local = state.direction in ("outbound", "internal") and state.initiator == state.endpoint_a
        b_is_local = state.direction in ("outbound", "internal") and state.initiator == state.endpoint_b
        if state.direction == "inbound":
            # initiator remote hai; endpoint jo bhi local hai wo dest side hai
            a_is_local = not a_is_local
            b_is_local = not b_is_local

        if a_is_local:
            bytes_out, bytes_in = state.a_to_b_bytes, state.b_to_a_bytes
        elif b_is_local:
            bytes_out, bytes_in = state.b_to_a_bytes, state.a_to_b_bytes
        else:
            bytes_out, bytes_in = state.a_to_b_bytes, state.b_to_a_bytes

        src_ip, src_port = state.initiator
        dst_ip, dst_port = state.endpoint_b if state.initiator == state.endpoint_a else state.endpoint_a

        return FlowRecord(
            flow_id=uuid.uuid4().hex[:16],
            ts_start=state.first_ts,
            ts_end=state.last_ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=state.proto,
            packets=state.packets,
            bytes_out=bytes_out,
            bytes_in=bytes_in,
            syn=state.syn,
            ack=state.ack,
            rst=state.rst,
            fin=state.fin,
            direction=state.direction,
            iface=state.iface,
            process_pid=state.pid,
            process_name=state.process_name,
            dns_qname=state.dns_qname,
            dns_qtype=state.dns_qtype,
            http_host=state.http_host,
            tls_sni=state.tls_sni,
            app_protocol=state.app_protocol,
        )


def summarize_flows(flows: Iterable[FlowRecord]) -> dict[str, int]:
    total = 0
    outbound_bytes = 0
    inbound_bytes = 0
    for flow in flows:
        total += 1
        outbound_bytes += flow.bytes_out
        inbound_bytes += flow.bytes_in
    return {"flows": total, "bytes_out": outbound_bytes, "bytes_in": inbound_bytes}
