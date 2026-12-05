"""Data exfiltration: bulk outbound transfer to a single external destination."""

from __future__ import annotations

from typing import Any

from ..randomizer import Randomizer
from ..traffic_generator import ScenarioRun, tcp_packet


def build(spec: dict[str, Any], rng: Randomizer, t0: float) -> ScenarioRun:
    client = spec.get("client_ip")
    server = spec.get("server_ip")
    port = int(spec.get("server_port", 4444))
    # Lower bound 1.0: NS-EXFIL-002's 5 MB/60s threshold must be met on every run,
    # otherwise a run like 4.19 MB is produced and the expected alert never fires.
    total_mb = float(spec.get("total_megabytes", 6)) * rng.rng.uniform(1.0, 1.6)
    total_bytes = int(total_mb * 1024 * 1024)
    # One IP packet cannot exceed 65,535 bytes (16-bit length field), and Scapy's
    # TCP checksum pseudoheader also packs a 16-bit length. The old 1.1 MB
    # "chunk" produced an invalid packet (wrpcap struct.error). Real exfil uses
    # MSS-size segments, so cap the segment at 65,400 bytes.
    segment_bytes = max(1200, min(int(float(spec.get("segment_kb", 64)) * 1024), 65_400))
    interval = max(0.01, float(spec.get("interval_seconds", 0.25)) * rng.rng.uniform(0.6, 1.5))

    sport = rng.source_port()
    packets = [
        tcp_packet(client, server, sport, port, t0, flags="S"),
        tcp_packet(server, client, port, sport, t0 + 0.02, flags="SA", ack=1001),
        tcp_packet(client, server, sport, port, t0 + 0.04, flags="A", ack=1),
    ]

    segment = rng.payload(segment_bytes)[:segment_bytes]
    sent = 0
    index = 0
    while sent < total_bytes:
        ts = t0 + 0.05 + index * interval
        packets.append(tcp_packet(client, server, sport, port, ts, flags="PA", payload=segment))
        packets.append(tcp_packet(server, client, port, sport, ts + 0.01, flags="A", ack=1))
        sent += len(segment)
        index += 1

    packets.append(tcp_packet(client, server, sport, port, packets[-1].time + 0.1, flags="FA"))
    packets.append(tcp_packet(server, client, port, sport, packets[-1].time + 0.12, flags="FA"))

    last_ts = packets[-1].time
    return ScenarioRun(
        name="data_exfiltration",
        risk_class="data_exfiltration",
        packets=packets,
        events=[{"class": "data_exfiltration", "ts": t0 + 0.05, "end_ts": last_ts}],
        started_at=t0,
        ended_at=last_ts,
        meta={"client": client, "server": server, "bytes_out": sent, "chunks": index},
    )
