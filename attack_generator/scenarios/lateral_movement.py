"""Lateral movement: SMB/RDP/WinRM attempts across multiple internal hosts."""

from __future__ import annotations

from typing import Any

from ..randomizer import Randomizer
from ..traffic_generator import ScenarioRun, tcp_packet


def build(spec: dict[str, Any], rng: Randomizer, t0: float) -> ScenarioRun:
    attacker = spec.get("attacker_ip")
    targets = list(spec.get("targets") or spec.get("internal_hosts") or [])
    ports = [int(p) for p in (spec.get("ports") or [445, 139, 3389, 5985])]
    delay = float(spec.get("delay_seconds", 0.2))

    packets = []
    ts = t0
    for target in targets:
        sport = rng.source_port()
        for port in ports:
            packets.append(tcp_packet(attacker, target, sport, port, ts, flags="S"))
            ts += delay

    last_ts = packets[-1].time
    return ScenarioRun(
        name="lateral_movement",
        risk_class="lateral_movement",
        packets=packets,
        events=[{"class": "lateral_movement", "ts": t0, "end_ts": last_ts}],
        started_at=t0,
        ended_at=last_ts,
        meta={"attacker": attacker, "targets": len(targets), "ports": ports},
    )
