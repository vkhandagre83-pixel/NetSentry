#!/usr/bin/env python
"""Verify the real (non-dry_run) prevention path on this machine.

It blocks one harmless, unused lab address with Windows Firewall, proves the
rule exists, rolls it back and proves the rule is gone again. Nothing else on
the host is touched, and the rules are named `NetSentryVerify*`.

An elevated terminal is required (`netsh advfirewall` refuses to add rules
otherwise). Usage:

    python tools_verify_prevention.py

Result is printed as JSON and also written to `logs/prevention_verify.json`.
"""

from __future__ import annotations

import json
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


def rule_present(rule_name: str) -> bool:
    """True when the firewall rule exists (netsh exits 0 even when it does not)."""
    result = subprocess.run(
        ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"],
        capture_output=True,
        text=True,
    )
    output = f"{result.stdout}\n{result.stderr}"
    if "No rules match" in output:
        return False
    return rule_name in output


def main() -> int:
    executor = ActionExecutor(dry_run=False)
    plan = executor.plan("firewall_block_ip", target_ip=TARGET_IP, rule_tag=RULE_TAG)

    report: dict = {
        "target_ip": TARGET_IP,
        "rule_tag": RULE_TAG,
        "platform": plan.get("platform"),
        "planned_commands": [" ".join(cmd) for cmd in plan.get("commands", [])],
        "planned_inverse": [" ".join(cmd) for cmd in plan.get("inverse", [])],
    }

    execute = executor.execute(plan)
    report["execute_status"] = execute.get("status")
    report["execute_error"] = execute.get("error")
    report["execute_output"] = execute.get("output")

    checks = {
        f"{RULE_TAG}-in present": rule_present(f"{RULE_TAG}-in"),
        f"{RULE_TAG}-out present": rule_present(f"{RULE_TAG}-out"),
    }

    rollback = executor.rollback(plan)
    report["rollback_status"] = rollback.get("status")
    report["rollback_error"] = rollback.get("error")

    checks[f"{RULE_TAG}-in removed"] = not rule_present(f"{RULE_TAG}-in")
    checks[f"{RULE_TAG}-out removed"] = not rule_present(f"{RULE_TAG}-out")

    report["checks"] = checks
    report["passed"] = (
        execute.get("status") == "executed"
        and rollback.get("status") == "rolled_back"
        and all(checks.values())
    )

    logs = ROOT / "logs"
    logs.mkdir(exist_ok=True)
    (logs / "prevention_verify.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
