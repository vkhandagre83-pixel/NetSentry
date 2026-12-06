"""Regression tests for the bounded-memory / no-silent-loss fixes.

Covers:
  * flow eviction emits the flow record (bytes/packets are not lost)
  * SocketTable does not call psutil.Process(pid) on every rebuild (name cache)
  * RuleEngine's cooldown map stays bounded
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.capture.flow_aggregator import FlowAggregator  # noqa: E402
from netsentry.correlation import correlation_engine  # noqa: E402
from netsentry.correlation.correlation_engine import SocketTable  # noqa: E402
from netsentry.detection.rule_engine import RuleEngine  # noqa: E402
from netsentry.schemas import FeatureSnapshot, PacketRecord  # noqa: E402


def _packet(ts: float, src: str, dst: str, sport: int, dport: int, length: int = 100) -> PacketRecord:
    return PacketRecord(
        ts=ts,
        src_ip=src,
        dst_ip=dst,
        src_port=sport,
        dst_port=dport,
        protocol="TCP",
        length=length,
        tcp_flags="PA",
        direction="outbound",
        iface="test0",
        dns_qname=None,
        dns_qtype=None,
        http_method=None,
        http_host=None,
        tls_sni=None,
        process_pid=None,
        process_name=None,
    )


def test_eviction_emits_flow_instead_of_dropping_it():
    """Crossing the budget must return the old flow record (no data loss)."""
    agg = FlowAggregator(max_flows=3)
    emitted = []
    for index in range(8):
        emitted.extend(agg.add(_packet(100.0 + index, "10.0.0.2", "10.0.0.1", 40000 + index, 80)))

    assert agg.evicted > 0
    assert len(emitted) >= agg.evicted
    assert all(flow.packets >= 1 for flow in emitted)
    assert any(flow.bytes_out > 0 for flow in emitted)


def _fake_conn(pid: int, lport: int, rip: str, rport: int):
    class _Addr:
        def __init__(self, ip: str, port: int) -> None:
            self.ip = ip
            self.port = port

    class _Conn:
        def __init__(self) -> None:
            self.pid = pid
            self.laddr = _Addr("10.0.0.1", lport)
            self.raddr = _Addr(rip, rport)
            self.type = 1

    return _Conn()


def test_socket_name_resolved_once_and_cached(monkeypatch):
    """No psutil call on rebuild; exactly once on lookup, then cached."""
    calls = {"n": 0}

    class _FakeProcess:
        def __init__(self, pid: int) -> None:
            calls["n"] += 1
            self._pid = pid

        def name(self) -> str:
            return "python.exe"

    import psutil

    monkeypatch.setattr(psutil, "Process", _FakeProcess)

    table = SocketTable()
    conn = _fake_conn(4242, 33172, "192.168.56.101", 4444)
    table.rebuild([conn], proto_resolver=lambda c: "TCP")
    assert calls["n"] == 0, "a rebuild must not call psutil.Process"

    pid, name = table.lookup("10.0.0.1", 33172, "192.168.56.101", 4444, "TCP")
    assert (pid, name) == (4242, "python.exe")
    assert calls["n"] == 1

    for _ in range(4):
        assert table.lookup("10.0.0.1", 33172, "192.168.56.101", 4444, "TCP") == (4242, "python.exe")
    assert calls["n"] == 1, f"the name should be cached, but was resolved: {calls['n']}"

    assert correlation_engine.SocketTable is SocketTable


def _rule(rule_id: str) -> dict:
    return {
        "id": rule_id,
        "name": rule_id,
        "entity": "source_ip",
        "window_seconds": 60,
        "min_events": 1,
        "logic": "all",
        "severity_hint": "high",
        "cooldown_seconds": 60,
        "conditions": [{"feature": "bytes_sent", "op": ">=", "value": 1.0}],
    }


def test_rule_cooldown_map_is_bounded():
    engine = RuleEngine({"rules": [_rule("R-1")]}, default_cooldown_seconds=60)
    engine.MAX_TRACKED_COOLDOWNS = 10

    for index in range(40):
        snapshot = FeatureSnapshot(
            entity_type="source_ip",
            entity_key=f"10.0.0.{index}",
            window_seconds=60,
            features={"bytes_sent": 5000.0},
            event_count=5,
            ts=1000.0 + index,
        )
        engine.evaluate(snapshot, ts=1000.0 + index)

    assert len(engine._last_fired) <= 10
    assert engine.stats()["tracks"] <= 10
