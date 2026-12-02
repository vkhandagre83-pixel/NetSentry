"""Build Scapy packets with explicit timestamps and write pcap + metadata."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from scapy.all import DNS, DNSQR, Ether, ICMP, IP, Raw, TCP, UDP, wrpcap

# Offline packet building par scapy route/MAC warnings ka koi matlab nahi
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

# Explicit MACs: warna scapy har packet par ARP se MAC resolve karne ki koshish
# karta hai (timeout ke saath), jisse dataset build crawl kar jaata hai.
GEN_SRC_MAC = "02:00:00:00:00:01"
GEN_DST_MAC = "02:00:00:00:00:02"


def _eth():
    return Ether(src=GEN_SRC_MAC, dst=GEN_DST_MAC)


@dataclass(slots=True)
class ScenarioRun:
    """Ek labelled scenario run."""

    name: str
    risk_class: str | None
    packets: list[Any]
    events: list[dict[str, Any]]
    started_at: float
    ended_at: float
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def packet_count(self) -> int:
        return len(self.packets)


# --------------------------------------------------------------------------- #
# packet builders
# --------------------------------------------------------------------------- #
def tcp_packet(src: str, dst: str, sport: int, dport: int, ts: float, flags: str = "S",
               payload: bytes = b"", seq: int = 1000, ack: int = 0):
    packet = _eth() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
    if payload:
        packet = packet / Raw(load=payload)
    packet.time = float(ts)
    return packet


def udp_packet(src: str, dst: str, sport: int, dport: int, ts: float, payload: bytes = b""):
    packet = _eth() / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport)
    if payload:
        packet = packet / Raw(load=payload)
    packet.time = float(ts)
    return packet


def dns_query_packet(src: str, dst: str, ts: float, qname: str, sport: int | None = None):
    packet = (
        _eth()
        / IP(src=src, dst=dst)
        / UDP(sport=sport or 53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname=qname))
    )
    packet.time = float(ts)
    return packet


def icmp_packet(src: str, dst: str, ts: float):
    packet = _eth() / IP(src=src, dst=dst) / ICMP()
    packet.time = float(ts)
    return packet


# --------------------------------------------------------------------------- #
# output
# --------------------------------------------------------------------------- #
def build_normal(spec: dict[str, Any], rng, t0: float) -> ScenarioRun:
    """Benign baseline traffic: short DNS names, HTTPS flows, SSH keepalives."""
    client = spec.get("client_ip")
    resolver = spec.get("resolver_ip", "8.8.8.8")
    web_ips = list(spec.get("web_ips") or ["93.184.216.34"])
    internal = spec.get("internal_host", "192.168.56.11")
    duration = float(spec.get("duration_seconds", 150))
    dns_count = int(spec.get("dns_queries", 40))
    https_count = int(spec.get("https_flows", 22))
    ssh_count = int(spec.get("ssh_flows", 6))

    packets: list[Any] = []

    # DNS: chhote, common names (koi tunnel signal nahi)
    for index in range(dns_count):
        ts = t0 + index * (duration / max(1, dns_count))
        packets.append(
            dns_query_packet(
                client, resolver, ts, rng.qname("example.com"), sport=rng.source_port()
            )
        )

    # HTTPS browsing: 3-way handshake + thoda data dono taraf
    for index in range(https_count):
        ts = t0 + index * (duration / max(1, https_count))
        sport = rng.source_port()
        web = rng.choice(web_ips)
        packets += [
            tcp_packet(client, web, sport, 443, ts, flags="S"),
            tcp_packet(web, client, 443, sport, ts + 0.02, flags="SA", ack=1001),
            tcp_packet(client, web, sport, 443, ts + 0.04, flags="A", ack=1),
            tcp_packet(client, web, sport, 443, ts + 0.05, flags="PA", payload=b"G" * 180),
            tcp_packet(web, client, 443, sport, ts + 0.12, flags="PA", payload=b"R" * 3200),
            tcp_packet(client, web, sport, 443, ts + 0.30, flags="FA"),
        ]

    # internal SSH session
    for index in range(ssh_count):
        ts = t0 + index * (duration / max(1, ssh_count))
        sport = rng.source_port()
        packets += [
            tcp_packet(client, internal, sport, 22, ts, flags="S"),
            tcp_packet(internal, client, 22, sport, ts + 0.02, flags="SA", ack=1001),
            tcp_packet(client, internal, sport, 22, ts + 0.05, flags="PA", payload=b"k" * 64),
            tcp_packet(internal, client, 22, sport, ts + 0.09, flags="PA", payload=b"o" * 96),
        ]

    packets.sort(key=lambda pkt: pkt.time)
    return ScenarioRun(
        name="normal",
        risk_class=None,
        packets=packets,
        events=[],
        started_at=t0,
        ended_at=t0 + duration,
        meta={"client": client, "dns": dns_count, "https": https_count, "ssh": ssh_count},
    )


def build_pcap(path: Path | str, packets: list[Any]) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if not packets:
        raise ValueError("pcap likhne ke liye packets chahiye")
    wrpcap(str(target), packets)
    return target
