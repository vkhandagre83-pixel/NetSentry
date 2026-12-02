"""DNS tunnelling: many long, unique, high-entropy query names."""

from __future__ import annotations

from typing import Any

from ..randomizer import Randomizer
from ..traffic_generator import ScenarioRun, dns_query_packet


def build(spec: dict[str, Any], rng: Randomizer, t0: float) -> ScenarioRun:
    client = spec.get("client_ip")
    resolver = spec.get("resolver_ip", "8.8.8.8")
    domain = spec.get("domain", "tunnel.example.com")
    queries = max(8, int(int(spec.get("queries", 45)) * rng.rng.uniform(0.55, 1.35)))
    label_len = max(30, int(int(spec.get("label_length", 55)) * rng.rng.uniform(0.75, 1.25)))
    interval = max(0.05, float(spec.get("interval_seconds", 0.4)) * rng.rng.uniform(0.6, 1.5))

    packets = []
    for index in range(queries):
        label = rng.tunnel_label(label_len + rng.rng.randint(-4, 4))
        qname = f"{label}.{index}.{domain}"
        packets.append(
            dns_query_packet(client, resolver, t0 + index * interval, qname, sport=52000 + (index % 900))
        )

    last_ts = packets[-1].time
    return ScenarioRun(
        name="dns_tunneling",
        risk_class="dns_tunneling",
        packets=packets,
        events=[{"class": "dns_tunneling", "ts": t0, "end_ts": last_ts}],
        started_at=t0,
        ended_at=last_ts,
        meta={"client": client, "domain": domain, "queries": queries, "label_length": label_len},
    )
