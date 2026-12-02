"""Scenario registry.

Har scenario: `build(spec, rng, t0) -> ScenarioRun` (packets + ground-truth events).
"""

from __future__ import annotations

from . import c2_beaconing, credential_stuffing, data_exfiltration, dns_tunneling, lateral_movement, port_scan

RISK_CLASSES = [
    "port_scanning",
    "c2_beaconing",
    "dns_tunneling",
    "lateral_movement",
    "credential_stuffing",
    "data_exfiltration",
    "privilege_escalation",
]

BUILDERS = {
    "port_scan": port_scan.build,
    "c2_beaconing": c2_beaconing.build,
    "dns_tunneling": dns_tunneling.build,
    "data_exfiltration": data_exfiltration.build,
    "lateral_movement": lateral_movement.build,
    "credential_stuffing": credential_stuffing.build,
}


def get_builder(name: str):
    if name not in BUILDERS:
        raise KeyError(f"unknown scenario '{name}'. Available: {sorted(BUILDERS)}")
    return BUILDERS[name]
