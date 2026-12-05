#!/usr/bin/env python
"""Verify the two process-entity rules against the real detection pipeline.

`NS-EXFIL-001` (large outbound transfer from one process) and `NS-C2-001`
(regular-interval beaconing from one process) only fire when a flow carries a
PID. A pcap replay has no PIDs and this host has no second machine on the lab
network right now, so this script drives the **production** objects directly:

    FeatureEngine  ->  RuleEngine  ->  DetectionService  ->  RiskEngine / evidence

The observations are synthetic (never on the wire), but every class, rule file
and scoring path is the same one the runtime uses. The script proves that a
process-attributed flow sequence reaches the rules, the risk fusion and the
evidence builder, and it prints/stores the resulting alerts so the result can be
audited (`logs/process_rules_verify.json`).

Usage:
    python tools_verify_process_rules.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.correlation.event_normalizer import Observation  # noqa: E402
from netsentry.detection.anomaly_detector import AnomalyDetector  # noqa: E402
from netsentry.detection.detection_service import DetectionService  # noqa: E402
from netsentry.detection.rule_engine import RuleEngine  # noqa: E402
from netsentry.features.feature_engine import FeatureEngine  # noqa: E402
from netsentry.risk.risk_engine import RiskEngine  # noqa: E402
from netsentry.risk.severity_engine import SeverityEngine  # noqa: E402
from netsentry.settings import load_settings  # noqa: E402
from netsentry.utils import now_ts  # noqa: E402

EXFIL_PID = 4242
EXFIL_PROCESS = "powershell.exe"
BEACON_PID = 5150
BEACON_PROCESS = "updater.exe"
ATTACKER = "192.168.56.50"  # the lab attacker VM address (documentation range in README)
EXFIL_TARGET = "203.0.113.10"
BEACON_TARGET = "198.51.100.7"


def observation(ts: float, src_port: int, dst_ip: str, dst_port: int, length: int, pid: int, name: str) -> Observation:
    return Observation(
        ts=ts,
        src_ip="192.168.56.1",
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        proto="TCP",
        length=length,
        direction="outbound",
        flags="PA",
        dns_qname=None,
        pid=pid,
        process_name=name,
        is_syn=False,
        is_ack=True,
        is_rst=False,
        is_fin=False,
        is_auth_port=False,
        is_admin_port=False,
    )


def main() -> int:
    settings = load_settings()
    features = FeatureEngine(max_window_seconds=600)
    anomaly = AnomalyDetector(settings.anomaly, settings.paths.models_dir)
    rules = RuleEngine(settings.rules_config, default_cooldown_seconds=0)
    captured: list = []

    service = DetectionService(
        feature_engine=features,
        rule_engine=rules,
        anomaly=anomaly,
        risk_engine=RiskEngine(settings.risk),
        severity_engine=SeverityEngine(settings.risk),
        on_alert=captured.extend,
    )

    now = now_ts()

    # 1) one 6 MB outbound flow from a single process -> NS-EXFIL-001
    features.ingest(
        observation(now - 5, 49152, EXFIL_TARGET, 443, 6_000_000, EXFIL_PID, EXFIL_PROCESS)
    )

    # 2) eight small connections every 2s to one host -> NS-C2-001
    for index in range(8):
        features.ingest(
            observation(
                now - 40 + index * 2,
                50000 + index,
                BEACON_TARGET,
                8443,
                400,
                BEACON_PID,
                BEACON_PROCESS,
            )
        )

    drafts = service.tick()

    found = {draft.rule_id: draft for draft in drafts}
    checks = {
        "NS-EXFIL-001 fired": "NS-EXFIL-001" in found,
        "NS-EXFIL-001 entity is process": found.get("NS-EXFIL-001").entity_type == "process"
        if "NS-EXFIL-001" in found
        else False,
        "NS-EXFIL-001 names the process": (
            found.get("NS-EXFIL-001").evidence.get("process_name") == EXFIL_PROCESS
            if "NS-EXFIL-001" in found
            else False
        ),
        "NS-C2-001 fired": "NS-C2-001" in found,
        "NS-C2-001 entity is process": found.get("NS-C2-001").entity_type == "process"
        if "NS-C2-001" in found
        else False,
        "NS-C2-001 names the process": (
            found.get("NS-C2-001").evidence.get("process_name") == BEACON_PROCESS
            if "NS-C2-001" in found
            else False
        ),
        "risk fused": all(draft.risk_score > 0 for draft in drafts),
        "severity assigned": all(draft.severity in ("low", "medium", "high", "critical") for draft in drafts),
    }

    report = {
        "mode": "synthetic process-attributed observations through the production pipeline",
        "rules_file": "config/detection_rules.yaml",
        "checks": checks,
        "passed": all(checks.values()),
        "alerts": [
            {
                "rule_id": draft.rule_id,
                "rule_name": draft.rule_name,
                "entity_type": draft.entity_type,
                "entity_key": draft.entity_key,
                "process_name": draft.evidence.get("process_name"),
                "severity": draft.severity,
                "risk_score": draft.risk_score,
                "title": draft.title,
                "conditions": draft.evidence.get("conditions"),
            }
            for draft in drafts
        ],
        "pipeline": "FeatureEngine -> RuleEngine -> DetectionService -> RiskEngine -> evidence",
        "note": (
            "Proves the process-entity rule path (attribution key -> features -> rule -> risk -> "
            "evidence). On-the-wire attribution still needs a second host on 192.168.56.0/24."
        ),
    }

    logs = ROOT / "logs"
    logs.mkdir(exist_ok=True)
    (logs / "process_rules_verify.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
