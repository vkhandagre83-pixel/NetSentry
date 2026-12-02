"""Evidence payloads: what exactly was observed, without any payload data."""

from __future__ import annotations

from typing import Any, Sequence

from ..schemas import FeatureSnapshot, RuleHit
from ..utils import iso_from_ts, now_ts
from ..features.network_features import top_values

EVIDENCE_FEATURES = (
    "packets",
    "bytes",
    "bytes_out",
    "bytes_in",
    "connections",
    "unique_dst_ports",
    "unique_dst_ips",
    "unique_src_ports",
    "syn_packets",
    "syn_ratio",
    "icmp_packets",
    "udp_packets",
    "auth_service_attempts",
    "remote_admin_attempts",
    "dns_queries",
    "dns_unique_names",
    "dns_max_qname_len",
    "interval_cv",
    "avg_flow_bytes",
)


def build_evidence(
    snapshot: FeatureSnapshot,
    hit: RuleHit,
    observations: Sequence | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    features = snapshot.features or {}
    selected = {
        key: round(float(features.get(key, 0.0) or 0.0), 3)
        for key in EVIDENCE_FEATURES
        if float(features.get(key, 0.0) or 0.0) != 0.0
    }

    evidence: dict[str, Any] = {
        "entity_type": snapshot.entity_type,
        "entity_key": snapshot.entity_key,
        "window_seconds": snapshot.window_seconds,
        "events_in_window": snapshot.event_count,
        "conditions": hit.conditions_met,
        "features": selected,
        "rule_description": hit.description,
        "mitigation_hint": hit.mitigation_hint,
        "generated_at": iso_from_ts(now_ts()),
    }

    if observations:
        evidence["top_destination_ports"] = top_values(observations, "dst_port", 6)
        evidence["top_destinations"] = top_values(observations, "dst_ip", 6)
        evidence["top_sources"] = top_values(observations, "src_ip", 6)
        dns_names = sorted({o.dns_qname for o in observations if o.dns_qname})
        if dns_names:
            evidence["dns_names_sample"] = dns_names[:6]
        evidence["first_seen"] = iso_from_ts(min(o.ts for o in observations))
        evidence["last_seen"] = iso_from_ts(max(o.ts for o in observations))

    if extra:
        evidence.update(extra)

    return evidence
