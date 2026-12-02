from __future__ import annotations

from netsentry.capture.flow_aggregator import FlowAggregator
from netsentry.schemas import PacketRecord


def make_packet(ts: float, src: str, dst: str, sport: int, dport: int, protocol: str = "TCP", flags: str = "", length: int = 60, direction: str = "inbound") -> PacketRecord:
    return PacketRecord(
        ts=ts,
        src_ip=src,
        dst_ip=dst,
        src_port=sport,
        dst_port=dport,
        protocol=protocol,
        length=length,
        tcp_flags=flags,
        direction=direction,
    )


def test_bidirectional_packets_merge_into_one_flow() -> None:
    agg = FlowAggregator(idle_timeout_seconds=5, max_duration_seconds=60)
    agg.add(make_packet(100.0, "192.168.56.50", "192.168.56.1", 41000, 22, flags="S", length=60))
    agg.add(make_packet(100.2, "192.168.56.1", "192.168.56.50", 22, 41000, flags="SA", length=60, direction="outbound"))

    assert agg.active_count == 1

    flows = agg.sweep(ts=200.0)
    assert len(flows) == 1
    flow = flows[0]
    assert flow.packets == 2
    assert {flow.src_ip, flow.dst_ip} == {"192.168.56.50", "192.168.56.1"}
    assert flow.bytes_out + flow.bytes_in == 120


def test_idle_flow_not_closed_early() -> None:
    agg = FlowAggregator(idle_timeout_seconds=30, max_duration_seconds=300)
    agg.add(make_packet(100.0, "10.0.0.2", "10.0.0.1", 5000, 80, flags="S"))
    assert agg.sweep(ts=110.0) == []
    assert agg.sweep(ts=140.0) != []


def test_tcp_reset_closes_flow_immediately() -> None:
    agg = FlowAggregator()
    agg.add(make_packet(100.0, "10.0.0.2", "10.0.0.1", 5000, 22, flags="S"))
    closed = agg.add(make_packet(100.5, "10.0.0.2", "10.0.0.1", 5000, 22, flags="R"))
    assert len(closed) == 1
    assert closed[0].rst == 1
    assert agg.active_count == 0


def test_dns_metadata_attached_to_flow() -> None:
    agg = FlowAggregator()
    packet = make_packet(100.0, "192.168.56.1", "8.8.8.8", 53535, 53, protocol="UDP", direction="outbound")
    packet.dns_qname = "tunnel.example.com"
    packet.dns_qtype = "1"
    agg.add(packet)
    flows = agg.drain()
    assert flows[0].dns_qname == "tunnel.example.com"
    assert flows[0].app_protocol == "dns"


def test_flow_budget_eviction() -> None:
    agg = FlowAggregator(max_flows=5)
    for index in range(12):
        agg.add(make_packet(100.0 + index, "10.0.0.2", "10.0.0.1", 40000 + index, 80))
    assert agg.active_count <= 5
    assert agg.evicted > 0
