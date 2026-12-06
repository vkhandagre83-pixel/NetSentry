#!/usr/bin/env python
"""Verify NS-EXFIL-001 and NS-C2-001 with real packets on this host.

The lab VM is not running, so there is no second host to attack from. This
script still produces real, captured, socket-attributed traffic **from this
host** on the host-only adapter:

  * exfiltration: a child process sends a 6 MB UDP burst to the broadcast
    address of the lab subnet (unused port, nobody listening) -> the flow is
    captured, the socket table resolves the PID, and `NS-EXFIL-001`
    (process entity, 5 MB+ outbound) must fire.
      * C2 beacon: a second child opens 10 sockets, one connection every 2 s to the
    same destination, each held open for 0.8 s -> regular intervals, small
    flows, and `NS-C2-001` must fire.

Nothing leaves the host-only network and no service is listening, so the
traffic is harmless. The NetSentry runtime must be running with capture
(elevated on Windows for socket attribution):

    python run_netsentry.py run
    python tools_verify_process_rules_live.py

The result is printed as JSON and written to `logs/process_rules_live.json`.
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
API = "http://127.0.0.1:8000"
TARGET = "192.168.56.255"  # broadcast of the host-only lab subnet
EXFIL_PORT = 9998
BEACON_PORT = 9997
EXFIL_BYTES = 6_000_000
BEACON_CONNECTIONS = 10
BEACON_INTERVAL = 2.0
BEACON_HOLD = 0.8


# --------------------------------------------------------------------- senders --
def send_exfil(target: str, port: int) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.connect((target, port))
    payload = b"x" * 1400
    sent = 0
    while sent < EXFIL_BYTES:
        sock.send(payload)
        sent += len(payload)
        if sent % (1400 * 300) == 0:
            time.sleep(0.02)
    sock.close()
    print(f"exfil child sent {sent} bytes via {target}:{port}")


def send_beacon(target: str, port: int) -> None:
    for _ in range(BEACON_CONNECTIONS):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.connect((target, port))
        sock.send(b"beacon" * 50)
        # A real beacon waits for the reply, so the socket stays open for a while.
        # Closing it immediately made the socket invisible to the 2 s psutil
        # refresh, even though the packets themselves were captured.
        time.sleep(BEACON_HOLD)
        sock.close()
        time.sleep(max(0.0, BEACON_INTERVAL - BEACON_HOLD))
    print(f"beacon child sent {BEACON_CONNECTIONS} connections via {target}:{port}")


# ------------------------------------------------------------------------ api --
def api_get(path: str) -> dict:
    try:
        with urllib.request.urlopen(f"{API}{path}", timeout=5) as response:
            data = json.load(response)
            return data if isinstance(data, dict) else {"data": data}
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        return {"error": str(exc)}


def find_evidence(since: float) -> tuple[list[dict], list[dict]]:
    flows = [
        row
        for row in api_get("/api/events/flows?limit=300").get("flows", [])
        if int(row.get("dst_port") or 0) in (EXFIL_PORT, BEACON_PORT)
    ]
    alerts = [
        row
        for row in api_get("/api/alerts?limit=200").get("alerts", [])
        if float(row.get("ts") or 0) >= since
        and row.get("rule_id") in ("NS-EXFIL-001", "NS-C2-001")
        and row.get("entity_type") == "process"
    ]
    return flows, alerts


def main() -> int:
    started = time.time()
    print(f"target {TARGET} · exfil :{EXFIL_PORT} · beacon :{BEACON_PORT}")

    exfil = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--mode", "exfil"])
    time.sleep(2.0)
    beacon = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--mode", "beacon"])

    exfil.wait(timeout=120)
    beacon.wait(timeout=120)

    flows: list[dict] = []
    alerts: list[dict] = []
    deadline = started + 240
    while time.time() < deadline:
        flows, alerts = find_evidence(started)
        rules = {row["rule_id"] for row in alerts}
        attributed = [row for row in flows if row.get("process_pid")]
        if rules >= {"NS-EXFIL-001", "NS-C2-001"} and attributed:
            break
        time.sleep(10)

    attributed = [row for row in flows if row.get("process_pid")]
    checks = {
        "flow(s) captured": bool(flows),
        "flow has a PID (socket attribution)": bool(attributed),
        "NS-EXFIL-001 fired on a process": any(r["rule_id"] == "NS-EXFIL-001" for r in alerts),
        "NS-C2-001 fired on a process": any(r["rule_id"] == "NS-C2-001" for r in alerts),
    }

    report = {
        "mode": "real captured packets on the host-only adapter (no lab VM required)",
        "started_at": started,
        "target": TARGET,
        "ports": {"exfil": EXFIL_PORT, "beacon": BEACON_PORT},
        "checks": checks,
        "passed": all(checks.values()),
        "flows": [
            {
                "src_ip": row.get("src_ip"),
                "dst_ip": row.get("dst_ip"),
                "dst_port": row.get("dst_port"),
                "packets": row.get("packets"),
                "bytes_out": row.get("bytes_out"),
                "process_pid": row.get("process_pid"),
                "process_name": row.get("process_name"),
            }
            for row in flows
        ],
        "alerts": [
            {
                "rule_id": row["rule_id"],
                "entity_type": row["entity_type"],
                "entity_key": row["entity_key"],
                "severity": row["severity"],
                "risk_score": row["risk_score"],
                "title": row["title"],
                "process_name": (row.get("evidence") or {}).get("process_name"),
            }
            for row in alerts
        ],
        "note": (
            "Traffic stays inside 192.168.56.0/24 and targets an unused port. The last "
            "mile that still needs the Kali VM is a cross-host attack scenario, not this "
            "rule path."
        ),
    }

    logs = ROOT / "logs"
    logs.mkdir(exist_ok=True)
    (logs / "process_rules_live.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    if "--mode" in sys.argv:
        mode = sys.argv[sys.argv.index("--mode") + 1]
        if mode == "exfil":
            send_exfil(TARGET, EXFIL_PORT)
        else:
            send_beacon(TARGET, BEACON_PORT)
        raise SystemExit(0)
    raise SystemExit(main())
