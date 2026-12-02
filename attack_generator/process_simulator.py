"""Process identity helpers.

Offline pcap mein PID hota hi nahi, isliye process-entity rules sirf **live**
traffic par chalte hain. Yeh module:

  * offline run ke metadata mein ek synthetic process identity likhta hai
    (documentation ke liye, pipeline mein inject nahi hota);
  * live mode ke liye is host ka ek asli process chunta hai.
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
    """Offline scenario ke liye documented identity (pipeline use nahi karti)."""
    key = risk_class or "normal"
    name = SIMULATED_NAMES.get(key, "sim_process.exe")
    return {"process_name": name, "pid": None, "note": "offline scenario - PIDs are not in pcap"}


def live_identity() -> dict:
    """Live mode: is host ka current process (jo traffic bhejega)."""
    try:
        proc = psutil.Process(os.getpid())
        return {"process_name": proc.name(), "pid": proc.pid, "note": "live sender process"}
    except Exception:  # pragma: no cover
        return {"process_name": "python.exe", "pid": None, "note": "unknown"}
