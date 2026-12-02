from __future__ import annotations

from netsentry.detection.rule_engine import RuleEngine
from netsentry.schemas import FeatureSnapshot
from netsentry.settings import load_yaml


def engine() -> RuleEngine:
    return RuleEngine(load_yaml("detection_rules.yaml"), default_cooldown_seconds=60)


def test_rules_load_from_yaml() -> None:
    rules = engine()
    assert len(rules.rules) >= 8
    ids = {rule["id"] for rule in rules.rules}
    assert "NS-RECON-001" in ids
    assert "NS-C2-001" in ids


def test_syn_scan_triggers() -> None:
    rules = engine()
    snapshot = FeatureSnapshot(
        entity_type="source_ip",
        entity_key="192.168.56.50",
        window_seconds=10,
        features={"unique_dst_ports": 120.0, "syn_packets": 120.0, "syn_ratio": 0.95},
        event_count=120,
        ts=1000.0,
    )
    hits = rules.evaluate(snapshot, ts=1000.0)
    assert any(hit.rule_id == "NS-RECON-001" for hit in hits)
    hit = next(h for h in hits if h.rule_id == "NS-RECON-001")
    assert hit.score >= 70
    assert hit.entity_key == "192.168.56.50"


def test_cooldown_prevents_duplicate_alerts() -> None:
    rules = engine()
    snapshot = FeatureSnapshot(
        "source_ip", "192.168.56.50", 10,
        {"unique_dst_ports": 120.0, "syn_packets": 120.0, "syn_ratio": 0.95}, 120, 1000.0,
    )
    assert rules.evaluate(snapshot, ts=1000.0)
    assert rules.evaluate(snapshot, ts=1001.0) == []
    # cooldown ke baad phir fire hona chahiye
    assert rules.evaluate(snapshot, ts=1200.0)


def test_no_trigger_below_threshold() -> None:
    rules = engine()
    snapshot = FeatureSnapshot(
        "source_ip", "192.168.56.5", 10,
        {"unique_dst_ports": 3.0, "syn_packets": 3.0, "syn_ratio": 0.3}, 5, 1000.0,
    )
    assert rules.evaluate(snapshot, ts=1000.0) == []


def test_dns_tunneling_rule() -> None:
    rules = engine()
    snapshot = FeatureSnapshot(
        "source_ip", "192.168.56.1", 60,
        {
            "dns_queries": 40.0,
            "dns_max_qname_len": 88.0,
            "dns_unique_names": 30.0,
        },
        40,
        1000.0,
    )
    hits = rules.evaluate(snapshot, ts=1000.0)
    assert any(hit.rule_id == "NS-DNS-001" for hit in hits)


def test_exfiltration_rule_on_process() -> None:
    rules = engine()
    snapshot = FeatureSnapshot(
        "process", "4242", 120,
        {"bytes_out": 9_000_000.0, "unique_dst_ips": 1.0}, 40, 1000.0,
    )
    hits = rules.evaluate(snapshot, ts=1000.0)
    assert any(hit.rule_id == "NS-EXFIL-001" for hit in hits)
    assert hits[0].severity_hint == "critical"
