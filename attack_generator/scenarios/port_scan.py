"""TCP SYN port scan (nmap -sS equivalent, SYN only)."""

from __future__ import annotations

from typing import Any

from ..randomizer import Randomizer
from ..traffic_generator import ScenarioRun, tcp_packet


def build(spec: dict[str, Any], rng: Randomizer, t0: float) -> ScenarioRun:
    target = spec.get("target") or spec.get("sensor_ip")
    attacker = spec.get("attacker_ip")
    start_port = int(spec.get("port_start", 1))
    end_port = int(spec.get("port_end", 120))
    pps = max(1.0, float(spec.get("packets_per_second", 120)))

    # Intensity jitter: warna saare variants identical hote hain aur model sirf
    # "120 ports @140pps" yaad kar leta hai (real scan par low confidence).
    port_count = max(20, int((end_port - start_port + 1) * rng.rng.uniform(0.45, 1.30)))
    pps = max(8.0, pps * rng.rng.uniform(0.5, 1.5))
    step = 1.0 / pps

    packets = []
    for index, port in enumerate(range(start_port, start_port + port_count)):
        packets.append(
            tcp_packet(attacker, target, rng.source_port(), port, t0 + index * step, flags="S")
        )

    last_ts = packets[-1].time
    return ScenarioRun(
        name="port_scan",
        risk_class="port_scanning",
        packets=packets,
        events=[{"class": "port_scanning", "ts": t0, "end_ts": last_ts}],
        started_at=t0,
        ended_at=last_ts,
        meta={"attacker": attacker, "target": target, "ports": port_count, "pps": round(pps, 1)},
    )
