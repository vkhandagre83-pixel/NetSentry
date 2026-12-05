"""Action executor: platform command plan + guarded execution + rollback.

Design rules:
  * With `dry_run=True` nothing executes; only the plan is built.
  * Clear separation between building and running a command (`plan()` / `execute()`).
  * Every action has an inverse, otherwise the config sets `reversible: false`
    and rollback refuses it.
  * `host_isolate` is deliberately not scripted: on the wrong profile it can lock
    the sensor itself out, so the executor returns `supported: false`.

Windows: `netsh advfirewall` (block), PowerShell `New-NetQosPolicy` (rate limit),
psutil suspend/resume/terminate (process).
Linux:   `iptables` (block + hashlimit), psutil (process).
"""

from __future__ import annotations

import platform
import subprocess
from typing import Any, Callable

import psutil

Runner = Callable[[list[str]], dict[str, Any]]

DEFAULT_RATE_BPS = 1_000_000  # 1 Mbps - enough for the lab, not for normal browsing


def _default_runner(command: list[str]) -> dict[str, Any]:
    completed = subprocess.run(
        command, capture_output=True, text=True, timeout=20, check=False
    )
    return {
        "returncode": completed.returncode,
        "stdout": (completed.stdout or "")[-2000:],
        "stderr": (completed.stderr or "")[-2000:],
    }


class PsutilProcessOps:
    def suspend(self, pid: int) -> None:
        psutil.Process(pid).suspend()

    def resume(self, pid: int) -> None:
        psutil.Process(pid).resume()

    def terminate(self, pid: int) -> None:
        psutil.Process(pid).terminate()


def _fmt(command: list[str]) -> str:
    return " ".join(str(part) for part in command)


def _prefix(ip: str) -> str:
    return f"{ip}/128" if ":" in ip else f"{ip}/32"


class ActionExecutor:
    def __init__(
        self,
        dry_run: bool = True,
        runner: Runner | None = None,
        process_ops: PsutilProcessOps | None = None,
        platform_name: str | None = None,
    ) -> None:
        self.dry_run = bool(dry_run)
        self.runner = runner or _default_runner
        self.process_ops = process_ops or PsutilProcessOps()
        self.platform = (platform_name or platform.system()).lower()

    # ------------------------------------------------------------------ plans --
    def plan(
        self,
        action: str,
        target_ip: str | None = None,
        target_pid: int | None = None,
        rule_tag: str = "NetSentry",
    ) -> dict[str, Any]:
        base: dict[str, Any] = {
            "action": action,
            "platform": self.platform,
            "target_ip": target_ip,
            "target_pid": target_pid,
            "rule_tag": rule_tag,
            "commands": [],
            "inverse": [],
            "supported": True,
            "note": "",
        }

        if action == "firewall_block_ip":
            if not target_ip:
                return {**base, "supported": False, "note": "IP target missing"}
            if self.platform.startswith("win"):
                base["commands"] = self._win_block(rule_tag, target_ip)
                base["inverse"] = self._win_unblock(rule_tag)
            else:
                base["commands"] = [
                    ["iptables", "-I", "INPUT", "-s", target_ip, "-j", "DROP"],
                    ["iptables", "-I", "OUTPUT", "-d", target_ip, "-j", "DROP"],
                ]
                base["inverse"] = [
                    ["iptables", "-D", "INPUT", "-s", target_ip, "-j", "DROP"],
                    ["iptables", "-D", "OUTPUT", "-d", target_ip, "-j", "DROP"],
                ]
            return base

        if action == "dns_block":
            if not target_ip:
                return {**base, "supported": False, "note": "IP target missing"}
            if self.platform.startswith("win"):
                base["commands"] = (
                    self._win_block(rule_tag, target_ip, proto="udp", port=53)
                    + self._win_block(rule_tag, target_ip, proto="tcp", port=53)
                )
                base["inverse"] = self._win_unblock(rule_tag, ["in", "out"], suffix=["udp", "tcp"])
            else:
                base["commands"] = [
                    ["iptables", "-I", "INPUT", "-s", target_ip, "-p", "udp", "--dport", "53", "-j", "DROP"],
                    ["iptables", "-I", "OUTPUT", "-d", target_ip, "-p", "udp", "--dport", "53", "-j", "DROP"],
                    ["iptables", "-I", "INPUT", "-s", target_ip, "-p", "tcp", "--dport", "53", "-j", "DROP"],
                    ["iptables", "-I", "OUTPUT", "-d", target_ip, "-p", "tcp", "--dport", "53", "-j", "DROP"],
                ]
                base["inverse"] = [["iptables", "-D"] + cmd[2:] for cmd in base["commands"]]
            base["note"] = "DNS (port 53) traffic to the target IP is blocked"
            return base

        if action == "rate_limit":
            if not target_ip:
                return {**base, "supported": False, "note": "IP target missing"}
            if self.platform.startswith("win"):
                base["commands"] = self._win_qos(rule_tag, target_ip)
                base["inverse"] = self._win_qos_remove(rule_tag)
                base["note"] = f"QoS throttle of {DEFAULT_RATE_BPS // 1000} kbps for the target IP"
            else:
                base["commands"] = [
                    [
                        "iptables", "-I", "INPUT", "-s", target_ip,
                        "-m", "hashlimit", "--hashlimit-above", "20/sec",
                        "--hashlimit-burst", "40", "--hashlimit-mode", "srcip",
                        "--hashlimit-name", rule_tag[:24].replace("-", "_"),
                        "-j", "DROP",
                    ]
                ]
                base["inverse"] = [
                    [
                        "iptables", "-D", "INPUT", "-s", target_ip,
                        "-m", "hashlimit", "--hashlimit-above", "20/sec",
                        "--hashlimit-burst", "40", "--hashlimit-mode", "srcip",
                        "--hashlimit-name", rule_tag[:24].replace("-", "_"),
                        "-j", "DROP",
                    ]
                ]
            return base

        if action == "process_suspend":
            if not target_pid:
                return {**base, "supported": False, "note": "PID missing"}
            base["native"] = "suspend"
            base["inverse_native"] = "resume"
            base["note"] = f"psutil suspend/resume for PID {target_pid}"
            return base

        if action == "process_terminate":
            if not target_pid:
                return {**base, "supported": False, "note": "PID missing"}
            base["native"] = "terminate"
            base["note"] = f"psutil terminate for PID {target_pid} - the state never comes back"
            return base

        if action == "host_isolate":
            return {
                **base,
                "supported": False,
                "note": (
                    "host_isolate is not scripted: on the wrong profile it locks the sensor "
                    "itself out. Follow the manual runbook (outbound+inbound block, "
                    "loopback allowed)."
                ),
            }

        return {**base, "supported": False, "note": f"action '{action}' is not in the executor"}

    # --------------------------------------------------------------- execution --
    def execute(self, plan: dict[str, Any]) -> dict[str, Any]:
        action = plan.get("action")
        if not plan.get("supported", False):
            return {
                "status": "unsupported",
                "output": [],
                "error": None,
                "note": plan.get("note", ""),
            }

        if self.dry_run:
            return {
                "status": "simulated",
                "output": [_fmt(cmd) for cmd in plan.get("commands", [])],
                "error": None,
                "note": "dry_run=true - the commands are a plan only, nothing executed",
            }

        native = plan.get("native")
        if native:
            try:
                getattr(self.process_ops, native)(int(plan.get("target_pid") or 0))
            except Exception as exc:
                return {"status": "failed", "output": [], "error": str(exc), "note": plan.get("note", "")}
            return {
                "status": "executed",
                "output": [f"{native}(pid={plan.get('target_pid')})"],
                "error": None,
                "note": plan.get("note", ""),
            }

        output: list[dict[str, Any]] = []
        for command in plan.get("commands", []):
            try:
                result = self.runner(command)
            except Exception as exc:
                cleanup = self._run_quiet(plan.get("inverse", []))
                return {
                    "status": "failed",
                    "output": output,
                    "error": f"{_fmt(command)}: {exc}",
                    "cleanup": cleanup,
                    "note": plan.get("note", ""),
                }
            entry = {
                "command": _fmt(command),
                "returncode": int(result.get("returncode", 1)),
                "stdout": result.get("stdout", ""),
                "stderr": result.get("stderr", ""),
            }
            output.append(entry)
            if entry["returncode"] != 0:
                cleanup = self._run_quiet(plan.get("inverse", []))
                return {
                    "status": "failed",
                    "output": output,
                    "error": f"{_fmt(command)} -> exit {entry['returncode']}",
                    "cleanup": cleanup,
                    "note": plan.get("note", ""),
                }

        return {
            "status": "executed",
            "output": output,
            "error": None,
            "note": plan.get("note", ""),
            "action": action,
        }

    def rollback(self, plan: dict[str, Any], simulate: bool = False) -> dict[str, Any]:
        if not plan.get("supported", False):
            return {
                "status": "unsupported",
                "output": [],
                "error": plan.get("note", "action is not supported on this platform"),
            }

        native = plan.get("inverse_native")
        if simulate or self.dry_run:
            return {
                "status": "simulated",
                "output": [_fmt(cmd) for cmd in plan.get("inverse", [])]
                + ([f"{native}(pid={plan.get('target_pid')})"] if native else []),
                "error": None,
                "note": "dry_run=true - the rollback is a plan only",
            }

        if native:
            try:
                getattr(self.process_ops, native)(int(plan.get("target_pid") or 0))
            except Exception as exc:
                return {"status": "failed", "output": [], "error": str(exc)}
            return {"status": "rolled_back", "output": [f"{native}(pid={plan.get('target_pid')})"], "error": None}

        output = self._run_quiet(plan.get("inverse", []))
        failed = [item for item in output if item["returncode"] != 0]
        return {
            "status": "failed" if failed else "rolled_back",
            "output": output,
            "error": None if not failed else f"{len(failed)} inverse command(s) failed",
        }

    # ------------------------------------------------------------------ helpers --
    def _run_quiet(self, commands: list[list[str]]) -> list[dict[str, Any]]:
        output: list[dict[str, Any]] = []
        for command in commands:
            try:
                result = self.runner(command)
                output.append(
                    {
                        "command": _fmt(command),
                        "returncode": int(result.get("returncode", 1)),
                        "stdout": result.get("stdout", ""),
                        "stderr": result.get("stderr", ""),
                    }
                )
            except Exception as exc:  # pragma: no cover - defensive
                output.append({"command": _fmt(command), "returncode": -1, "stderr": str(exc)})
        return output

    def _win_block(self, name: str, ip: str, proto: str | None = None, port: int | None = None) -> list[list[str]]:
        suffix = f"-{proto}" if proto else ""
        commands: list[list[str]] = []
        for direction in ("in", "out"):
            rule = f"name={name}{suffix}-{direction}"
            argv = [
                "netsh", "advfirewall", "firewall", "add", "rule", rule,
                f"dir={direction}", "action=block", f"remoteip={ip}",
            ]
            if proto and port:
                argv += [f"protocol={proto}", f"remoteport={port}"]
            commands.append(argv)
        return commands

    def _win_unblock(
        self, name: str, directions: list[str] | None = None, suffix: list[str] | None = None
    ) -> list[list[str]]:
        directions = directions or ["in", "out"]
        commands = []
        for proto_suffix in suffix or [""]:
            for direction in directions:
                label = f"-{proto_suffix}" if proto_suffix else ""
                commands.append(
                    [
                        "netsh", "advfirewall", "firewall", "delete", "rule",
                        f"name={name}{label}-{direction}",
                    ]
                )
        return commands

    def _win_qos(self, name: str, ip: str) -> list[list[str]]:
        prefix = _prefix(ip)
        return [
            self._ps(
                f'New-NetQosPolicy -Name "{name}-src" -IPSrcPrefixMatchCondition "{prefix}" '
                f"-ThrottleRateActionBitsPerSecond {DEFAULT_RATE_BPS} -Confirm:$false"
            ),
            self._ps(
                f'New-NetQosPolicy -Name "{name}-dst" -IPDstPrefixMatchCondition "{prefix}" '
                f"-ThrottleRateActionBitsPerSecond {DEFAULT_RATE_BPS} -Confirm:$false"
            ),
        ]

    def _win_qos_remove(self, name: str) -> list[list[str]]:
        return [
            self._ps(f'Remove-NetQosPolicy -Name "{name}-src" -Confirm:$false'),
            self._ps(f'Remove-NetQosPolicy -Name "{name}-dst" -Confirm:$false'),
        ]

    @staticmethod
    def _ps(script: str) -> list[str]:
        return ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script]
