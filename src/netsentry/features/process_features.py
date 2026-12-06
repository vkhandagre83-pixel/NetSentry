"""Per-process features.

For beacon regularity: the coefficient of variation (std/mean) of new-connection
start times. A regular C2 beacon -> small CV (~0.0-0.2).
"""

from __future__ import annotations

from typing import Sequence

from ..utils import coefficient_of_variation


def compute_process_features(observations: Sequence, entity_key: str) -> dict[str, float]:
    obs = list(observations)
    if not obs:
        return {
            "packets": 0.0,
            "bytes_out": 0.0,
            "bytes_in": 0.0,
            "connections": 0.0,
            "unique_dst_ips": 0.0,
            "interval_cv": 1.0,
            "avg_flow_bytes": 0.0,
        }

    obs.sort(key=lambda o: o.ts)
    bytes_out = sum(o.length for o in obs if o.direction == "outbound")
    bytes_in = sum(o.length for o in obs if o.direction == "inbound")

    # Only the process's own outbound packets start a connection. Counting the
    # server's replies as well would double the connection list and turn every
    # response into a zero-length gap, so a real beacon to a live C2 server
    # scored interval_cv 1.0 and never matched NS-C2-001.
    seen: set[tuple[str, int, int]] = set()
    connection_starts: list[float] = []
    for o in obs:
        if o.direction != "outbound":
            continue
        key = (o.dst_ip, o.dst_port, o.src_port)
        if key not in seen:
            seen.add(key)
            connection_starts.append(o.ts)

    gaps = [
        connection_starts[i + 1] - connection_starts[i]
        for i in range(len(connection_starts) - 1)
    ]

    connections = len(seen)
    total_bytes = bytes_out + bytes_in
    dst_ips = {o.dst_ip for o in obs}

    return {
        "packets": float(len(obs)),
        "bytes_out": float(bytes_out),
        "bytes_in": float(bytes_in),
        "bytes_sent": float(bytes_out),
        "bytes_recv": float(bytes_in),
        "connections": float(connections),
        "unique_dst_ips": float(len(dst_ips)),
        "unique_dst_ports": float(len({o.dst_port for o in obs if o.dst_port})),
        "interval_cv": round(coefficient_of_variation(gaps), 3),
        "avg_interval_seconds": round(sum(gaps) / len(gaps), 2) if gaps else 0.0,
        "avg_flow_bytes": round(total_bytes / connections, 2) if connections else 0.0,
        "dns_queries": float(sum(1 for o in obs if o.dns_qname)),
        "duration_seconds": round(obs[-1].ts - obs[0].ts, 2),
    }
