"""C2 beaconing: regular small HTTPS-ish callbacks to one external host."""

from __future__ import annotations

from typing import Any

from ..randomizer import Randomizer
from ..traffic_generator import ScenarioRun, tcp_packet


def build(spec: dict[str, Any], rng: Randomizer, t0: float) -> ScenarioRun:
    client = spec.get("beacon_ip")
    server = spec.get("c2_ip")
    port = int(spec.get("c2_port", 8443))
    interval = max(0.5, float(spec.get("interval_seconds", 5.0)) * rng.rng.uniform(0.6, 1.6))
    jitter = float(spec.get("jitter_seconds", 0.35)) * rng.rng.uniform(0.5, 2.0)
    count = max(4, int(int(spec.get("count", 18)) * rng.rng.uniform(0.5, 1.4)))
    payload = b"PING" * max(1, int(spec.get("payload_bytes", 96)) // 4)

    packets = []
    for index in range(count):
        ts = t0 + index * max(0.5, interval + rng.rng.uniform(-jitter, jitter))
        sport = rng.source_port()
        packets.append(tcp_packet(client, server, sport, port, ts, flags="S"))
        packets.append(tcp_packet(server, client, port, sport, ts + 0.02, flags="SA", ack=1001))
        packets.append(tcp_packet(client, server, sport, port, ts + 0.04, flags="A", ack=1))
        packets.append(tcp_packet(client, server, sport, port, ts + 0.05, flags="PA", payload=payload))
        packets.append(tcp_packet(server, client, port, sport, ts + 0.07, flags="A", ack=1))
        packets.append(tcp_packet(client, server, sport, port, ts + 0.08, flags="FA"))
        packets.append(tcp_packet(server, client, port, sport, ts + 0.10, flags="FA"))

    last_ts = packets[-1].time
    return ScenarioRun(
        name="c2_beaconing",
        risk_class="c2_beaconing",
        packets=packets,
        events=[{"class": "c2_beaconing", "ts": t0, "end_ts": last_ts}],
        started_at=t0,
        ended_at=last_ts,
        meta={"client": client, "server": server, "interval": interval, "beacons": count},
    )
