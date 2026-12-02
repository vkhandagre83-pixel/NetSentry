"""Credential stuffing: many connection attempts to one auth service port."""

from __future__ import annotations

from typing import Any

from ..randomizer import Randomizer
from ..traffic_generator import ScenarioRun, tcp_packet


def build(spec: dict[str, Any], rng: Randomizer, t0: float) -> ScenarioRun:
    attacker = spec.get("attacker_ip")
    target = spec.get("target") or spec.get("sensor_ip")
    port = int(spec.get("port", 22))
    attempts = max(6, int(int(spec.get("attempts", 30)) * rng.rng.uniform(0.4, 1.4)))
    interval = max(0.05, float(spec.get("interval_seconds", 0.5)) * rng.rng.uniform(0.5, 1.6))

    packets = []
    for index in range(attempts):
        ts = t0 + index * interval
        sport = rng.source_port()
        packets.append(tcp_packet(attacker, target, sport, port, ts, flags="S"))
        # service rejects / closes
        packets.append(tcp_packet(target, attacker, port, sport, ts + 0.01, flags="RA"))
        packets.append(tcp_packet(attacker, target, sport, port, ts + 0.02, flags="A"))

    last_ts = packets[-1].time
    return ScenarioRun(
        name="credential_stuffing",
        risk_class="credential_stuffing",
        packets=packets,
        events=[{"class": "credential_stuffing", "ts": t0, "end_ts": last_ts}],
        started_at=t0,
        ended_at=last_ts,
        meta={"attacker": attacker, "target": target, "port": port, "attempts": attempts},
    )
