#!/usr/bin/env python
"""Verify the real (non-dry_run) prevention paths on this Windows machine.

Two scoped, reversible actions are exercised against an unused lab address
(`192.168.56.99`), so nothing else on the host is touched:

  * `firewall_block_ip` - two `netsh advfirewall` rules (`NetSentryVerify-*`)
  * `rate_limit`        - two PowerShell `New-NetQosPolicy` throttles
                          (`NetSentryVerify-src` / `NetSentryVerify-dst`, 1 Mbps)

For each action the script adds the object, proves it exists (with its throttle
value for QoS), rolls it back with the inverse commands and proves it is gone.

An elevated terminal is required (both `netsh advfirewall` and `New-NetQosPolicy`
refuse to change host policy otherwise). Usage:

    python tools_verify_prevention.py            # both actions
    python tools_verify_prevention.py firewall   # only the firewall block
    python tools_verify_prevention.py qos        # only the QoS rate limit

The result is printed as JSON and written to `logs/prevention_verify.json`.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.prevention.executor import ActionExecutor  # noqa: E402

TARGET_IP = "192.168.56.99"  # unused address in the host-only lab subnet
RULE_TAG = "NetSentryVerify"


def run(command: list[str]) -> tuple[int, str]:
    result = subprocess.run(command, capture_output=True, text=True)
    return result.returncode, f"{result.stdout}\n{result.stderr}".strip()


# --------------------------------------------------------------------- probes --
def firewall_rule_present(rule_name: str) -> bool:
    """True when the firewall rule exists (netsh exits 0 even when it does not)."""
    _code, output = run(
        ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"]
    )
    if "No rules match" in output:
        return False
    return rule_name in output


def qos_names() -> set[str]:
    """Names of the NetSentry verification QoS policies currently in the store."""
    _code, output = run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f"Get-NetQosPolicy -ErrorAction SilentlyContinue | "
            f"Where-Object {{ $_.Name -like '{RULE_TAG}*' }} | "
            "Select-Object -ExpandProperty Name",
        ]
    )
    return {line.strip() for line in output.splitlines() if line.strip().startswith(RULE_TAG)}


def qos_throttle(name: str) -> int | None:
    """Throttle rate (bits/sec) of one QoS policy, or None when it does not exist.

    The policy object is read back from the local QoS store (independent of the
    command that created it). `Get-NetQosPolicy` renders the throttle as
    `ThrottleRate   : 1 MBits/sec`, so that line is parsed.
    """
    _code, output = run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f"Get-NetQosPolicy -Name '{name}' -ErrorAction SilentlyContinue | "
            "Out-String -Width 200",
        ]
    )
    match = re.search(r"ThrottleRate\s*:\s*([0-9.]+)\s*([KMG]?)Bits/sec", output, re.IGNORECASE)
    if not match:
        return None
    value = float(match.group(1))
    scale = {"": 1, "K": 1_000, "M": 1_000_000, "G": 1_000_000_000}[match.group(2).upper()]
    return int(value * scale)


# --------------------------------------------------------------------- checks --
def verify_firewall(executor: ActionExecutor) -> dict:
    plan = executor.plan("firewall_block_ip", target_ip=TARGET_IP, rule_tag=RULE_TAG)
    report: dict = {
        "action": "firewall_block_ip",
        "target_ip": TARGET_IP,
        "planned_commands": [" ".join(cmd) for cmd in plan.get("commands", [])],
        "planned_inverse": [" ".join(cmd) for cmd in plan.get("inverse", [])],
    }
    report["execute"] = executor.execute(plan)
    checks = {
        f"{RULE_TAG}-in present": firewall_rule_present(f"{RULE_TAG}-in"),
        f"{RULE_TAG}-out present": firewall_rule_present(f"{RULE_TAG}-out"),
    }
    report["rollback"] = executor.rollback(plan)
    checks[f"{RULE_TAG}-in removed"] = not firewall_rule_present(f"{RULE_TAG}-in")
    checks[f"{RULE_TAG}-out removed"] = not firewall_rule_present(f"{RULE_TAG}-out")
    report["checks"] = checks
    report["passed"] = (
        report["execute"].get("status") == "executed"
        and report["rollback"].get("status") == "rolled_back"
        and all(checks.values())
    )
    return report


def verify_qos(executor: ActionExecutor) -> dict:
    plan = executor.plan("rate_limit", target_ip=TARGET_IP, rule_tag=RULE_TAG)
    report: dict = {
        "action": "rate_limit",
        "target_ip": TARGET_IP,
        "planned_commands": [" ".join(cmd) for cmd in plan.get("commands", [])],
        "planned_inverse": [" ".join(cmd) for cmd in plan.get("inverse", [])],
        "throttle_bps": None,
    }
    report["execute"] = executor.execute(plan)

    names = qos_names()
    report["policies_after_execute"] = sorted(names)
    src_rate = qos_throttle(f"{RULE_TAG}-src")
    dst_rate = qos_throttle(f"{RULE_TAG}-dst")
    report["throttle_bps"] = {"src": src_rate, "dst": dst_rate}

    checks = {
        f"{RULE_TAG}-src present": f"{RULE_TAG}-src" in names,
        f"{RULE_TAG}-dst present": f"{RULE_TAG}-dst" in names,
        f"{RULE_TAG}-src throttled at 1 Mbps": src_rate == 1_000_000,
        f"{RULE_TAG}-dst throttled at 1 Mbps": dst_rate == 1_000_000,
    }

    report["rollback"] = executor.rollback(plan)
    names_after = qos_names()
    report["policies_after_rollback"] = sorted(names_after)
    checks[f"{RULE_TAG}-src removed"] = f"{RULE_TAG}-src" not in names_after
    checks[f"{RULE_TAG}-dst removed"] = f"{RULE_TAG}-dst" not in names_after
    report["checks"] = checks
    report["passed"] = (
        report["execute"].get("status") == "executed"
        and report["rollback"].get("status") == "rolled_back"
        and all(checks.values())
    )
    return report


def main(argv: list[str]) -> int:
    wanted = {arg.lower() for arg in argv} or {"firewall", "qos"}
    executor = ActionExecutor(dry_run=False)

    report: dict = {
        "target_ip": TARGET_IP,
        "rule_tag": RULE_TAG,
        "platform": executor.platform,
    }
    if "firewall" in wanted:
        report["firewall"] = verify_firewall(executor)
    if "qos" in wanted:
        report["qos"] = verify_qos(executor)

    sections = [value for key, value in report.items() if isinstance(value, dict) and "checks" in value]
    report["passed"] = bool(sections) and all(section["passed"] for section in sections)

    logs = ROOT / "logs"
    logs.mkdir(exist_ok=True)
    (logs / "prevention_verify.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
