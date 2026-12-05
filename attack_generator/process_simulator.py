"""Process identity helpers.

An offline pcap has no PID at all, so process-entity rules only run on **live**
traffic. This module:
  * writes a synthetic process identity into the offline run metadata
    (for documentation, it is not injected into the pipeline);
  * picks a real process on this host for live mode.
"""

from __future__ import annotations

import os

import psutil

SIMULATED_NAMES = {
    "port_scanning": "sim_scanner.exe",
    "c2_beaconing": "sim_beacon.exe",
    "dns_tunneling": "sim_dnstunnel.exe",
    "data_exfiltration": "sim_exfil.exe",
    "lateral_movement": "sim_lateral.exe",
    "credential_stuffing": "sim_bruteforce.exe",
    "normal": "sim_browser.exe",
}


def simulated_identity(risk_class: str | None) -> dict:
    """Documented identity for an offline scenario (the pipeline does not use it)."""
    key = risk_class or "normal"
    name = SIMULATED_NAMES.get(key, "sim_process.exe")
    return {"process_name": name, "pid": None, "note": "offline scenario - PIDs are not in pcap"}


def live_identity() -> dict:
    """Live mode: the current process on this host (the one sending traffic)."""
    try:
        proc = psutil.Process(os.getpid())
        return {"process_name": proc.name(), "pid": proc.pid, "note": "live sender process"}
    except Exception:  # pragma: no cover
        return {"process_name": "python.exe", "pid": None, "note": "unknown"}
