"""Phase 3 prevention tests: policy gating, approval queue, execution, rollback.

Koi real firewall command nahi chalti - executor ko fake runner/process ops diye
jaate hain, aur dry_run default true hai.
"""

from __future__ import annotations

import threading

import pytest

from netsentry.prevention.executor import ActionExecutor
from netsentry.prevention.policy import PreventionPolicy
from netsentry.prevention.service import PreventionService
from netsentry.utils import now_ts


class FakeRunner:
    def __init__(self, fail_on: int | None = None) -> None:
        self.commands: list[list[str]] = []
        self.fail_on = fail_on

    def __call__(self, command: list[str]) -> dict:
        self.commands.append(command)
        if self.fail_on is not None and len(self.commands) == self.fail_on:
            return {"returncode": 1, "stdout": "", "stderr": "access denied"}
        return {"returncode": 0, "stdout": "ok", "stderr": ""}


class FakeProcessOps:
    def __init__(self) -> None:
        self.suspended: list[int] = []
        self.resumed: list[int] = []
        self.terminated: list[int] = []

    def suspend(self, pid: int) -> None:
        self.suspended.append(pid)

    def resume(self, pid: int) -> None:
        self.resumed.append(pid)

    def terminate(self, pid: int) -> None:
        self.terminated.append(pid)


def build_service(
    workdir,
    mode: str = "soft-prevention",
    dry_run: bool = True,
    max_per_hour: int = 5,
) -> tuple[PreventionService, FakeRunner, FakeProcessOps]:
    workdir.mode = mode
    cfg = dict(workdir.prevention)
    defaults = dict(cfg.get("defaults") or {})
    defaults["dry_run"] = dry_run
    defaults["max_actions_per_hour"] = max_per_hour
    cfg["defaults"] = defaults
    workdir.prevention = cfg

    runner = FakeRunner()
    ops = FakeProcessOps()
    executor = ActionExecutor(
        dry_run=dry_run, runner=runner, process_ops=ops, platform_name="Windows"
    )
    return PreventionService(workdir, executor=executor), runner, ops


# ------------------------------------------------------------------ policy ---
def test_monitor_only_refuses_everything(workdir) -> None:
    service, _, _ = build_service(workdir, mode="monitor-only")

    result = service.propose(
        entity_type="source_ip",
        entity_key="203.0.113.9",
        risk_class="port_scanning",
        probability=0.99,
        signals=6,
    )

    assert result["created"] is False
    assert "monitor-only" in result["reason"]
    assert service.repo.recent(limit=10) == []


def test_tier_thresholds_come_from_config(workdir) -> None:
    policy = PreventionPolicy(workdir.prevention, "soft-prevention", local_ips=set())

    assert policy.classify("port_scanning", 0.72, 2)["tier"] == "soft"
    assert policy.classify("port_scanning", 0.90, 3)["tier"] == "hard"
    lower = policy.classify("port_scanning", 0.50, 5)
    assert lower["tier"] is None
    assert "thresholds meet nahi hue" in lower["reason"]


def test_allowlisted_targets_are_never_touched(workdir) -> None:
    service, _, _ = build_service(workdir)

    loopback = service.propose(
        entity_type="source_ip",
        entity_key="127.0.0.1",
        risk_class="port_scanning",
        probability=0.99,
        signals=6,
    )
    assert loopback["created"] is False
    assert "allowlist" in loopback["reason"]

    critical_process = service.propose(
        entity_type="process",
        entity_key="lsass.exe",
        risk_class="privilege_escalation",
        probability=0.99,
        signals=8,
    )
    assert critical_process["created"] is False
    assert "allowlist" in critical_process["reason"]
    assert service.repo.recent(limit=10) == []


def test_explicit_hard_action_is_refused_in_soft_mode(workdir) -> None:
    service, runner, _ = build_service(workdir, mode="soft-prevention")

    result = service.propose(
        entity_type="source_ip",
        entity_key="203.0.113.9",
        risk_class="port_scanning",
        probability=0.95,
        signals=6,
        action="firewall_block_ip",
    )

    assert result["created"] is False
    assert "allowed nahi" in result["reason"]
    assert runner.commands == []


def test_hard_trigger_in_soft_mode_falls_back_to_reversible_action(workdir) -> None:
    service, _, _ = build_service(workdir, mode="soft-prevention")

    result = service.propose(
        entity_type="source_ip",
        entity_key="203.0.113.9",
        risk_class="port_scanning",
        probability=0.95,
        signals=6,
    )

    assert result["created"] is True
    assert result["action"]["tier"] == "hard"
    assert result["action"]["action"] == "rate_limit"
    assert any("fallback" in line for line in result["action"]["rationale"])


# --------------------------------------------------------------- workflow ----
def test_proposal_waits_for_approval_then_simulates_and_rolls_back(workdir) -> None:
    service, runner, _ = build_service(workdir, dry_run=True)

    result = service.propose(
        entity_type="source_ip",
        entity_key="203.0.113.9",
        risk_class="port_scanning",
        probability=0.75,
        signals=2,
    )
    assert result["created"] is True
    action = result["action"]
    assert action["state"] == "pending_approval"
    assert action["requires_approval"] is True
    assert action["plan"] == {}
    assert runner.commands == []

    approved = service.approve(action["id"], actor="tester")
    assert approved["ok"] is True
    assert approved["action"]["state"] == "simulated"
    assert approved["action"]["decided_by"] == "tester"
    assert approved["action"]["plan"]["commands"], "dry run mein bhi plan record hota hai"
    assert runner.commands == [], "dry_run mein kuch execute nahi hota"

    rolled = service.rollback(action["id"], actor="tester")
    assert rolled["ok"] is True
    assert rolled["action"]["state"] == "rolled_back"
    assert rolled["action"]["rolled_back_at"] is not None


def test_reject_keeps_action_out_of_execution(workdir) -> None:
    service, runner, _ = build_service(workdir)

    result = service.propose(
        entity_type="source_ip",
        entity_key="198.51.100.7",
        risk_class="port_scanning",
        probability=0.75,
        signals=2,
    )
    action_id = result["action"]["id"]

    rejected = service.reject(action_id, actor="tester", note="false positive")
    assert rejected["ok"] is True
    assert rejected["action"]["state"] == "rejected"
    assert service.approve(action_id)["ok"] is False
    assert runner.commands == []


def test_hard_mode_executes_firewall_and_rolls_back(workdir) -> None:
    service, runner, _ = build_service(
        workdir, mode="hard-containment", dry_run=False
    )

    result = service.propose(
        entity_type="source_ip",
        entity_key="203.0.113.50",
        risk_class="port_scanning",
        probability=0.95,
        signals=5,
    )
    assert result["action"]["action"] == "firewall_block_ip"
    assert result["action"]["state"] == "pending_approval"

    approved = service.approve(result["action"]["id"], actor="tester")
    assert approved["ok"] is True
    assert approved["action"]["state"] == "executed"
    assert len(runner.commands) == 2  # inbound + outbound block
    assert all("advfirewall" in command for command in runner.commands)
    assert approved["action"]["expires_at"] is not None

    rolled = service.rollback(result["action"]["id"], actor="tester")
    assert rolled["ok"] is True
    assert rolled["action"]["state"] == "rolled_back"
    assert len(runner.commands) == 4
    assert all("delete" in command for command in runner.commands[2:])


def test_irreversible_action_cannot_be_rolled_back(workdir) -> None:
    service, _, ops = build_service(workdir, mode="hard-containment", dry_run=False)

    result = service.propose(
        entity_type="process",
        entity_key="powershell.exe",
        risk_class="privilege_escalation",
        probability=0.97,
        signals=6,
        target_pid=4242,
    )
    assert result["created"] is True
    assert result["action"]["action"] == "process_terminate"
    assert result["action"]["reversible"] is False

    approved = service.approve(result["action"]["id"], actor="tester")
    assert approved["action"]["state"] == "executed"
    assert ops.terminated == [4242]

    rolled = service.rollback(result["action"]["id"], actor="tester")
    assert rolled["ok"] is False
    assert rolled["code"] == "irreversible"
    assert service.action(result["action"]["id"])["state"] == "executed"


def test_suspend_action_is_reversible(workdir) -> None:
    service, _, ops = build_service(workdir, dry_run=False)

    result = service.propose(
        entity_type="process",
        entity_key="chrome.exe",
        risk_class="privilege_escalation",
        probability=0.87,
        signals=4,
        target_pid=777,
    )
    assert result["action"]["action"] == "process_suspend"
    service.approve(result["action"]["id"], actor="tester")
    assert ops.suspended == [777]

    rolled = service.rollback(result["action"]["id"], actor="tester")
    assert rolled["ok"] is True
    assert ops.resumed == [777]


def test_hourly_cap_blocks_extra_actions(workdir) -> None:
    service, _, _ = build_service(workdir, mode="soft-prevention", max_per_hour=1)

    first = service.propose(
        entity_type="source_ip",
        entity_key="203.0.113.11",
        risk_class="port_scanning",
        probability=0.75,
        signals=2,
    )
    service.approve(first["action"]["id"])

    second = service.propose(
        entity_type="source_ip",
        entity_key="203.0.113.12",
        risk_class="port_scanning",
        probability=0.75,
        signals=2,
    )
    assert second["created"] is False
    assert "hourly limit" in second["reason"]


def test_duplicate_proposal_is_deduped(workdir) -> None:
    service, _, _ = build_service(workdir)

    first = service.propose(
        entity_type="source_ip",
        entity_key="203.0.113.13",
        risk_class="port_scanning",
        probability=0.75,
        signals=2,
    )
    second = service.propose(
        entity_type="source_ip",
        entity_key="203.0.113.13",
        risk_class="port_scanning",
        probability=0.80,
        signals=3,
    )

    assert first["created"] is True
    assert second["created"] is False
    assert "already" in second["reason"]


def test_forecast_tick_proposes_only_when_prevention_enabled(workdir) -> None:
    forecast = {
        "active": [
            {
                "entity_type": "source_ip",
                "entity_key": "203.0.113.77",
                "risk_class": "dns_tunneling",
                "probability": 0.88,
                "signals": 4,
                "priority": 71.2,
            }
        ]
    }

    off, _, _ = build_service(workdir, mode="monitor-only")
    assert off.tick(forecast) == []

    on, _, _ = build_service(workdir, mode="soft-prevention")
    created = on.tick(forecast)
    assert len(created) == 1
    assert created[0]["action"] == "dns_block"
    assert created[0]["source"] == "forecast"
    assert created[0]["state"] == "pending_approval"


def test_expired_actions_roll_back_automatically(workdir) -> None:
    service, runner, _ = build_service(workdir, mode="hard-containment", dry_run=False)
    result = service.propose(
        entity_type="source_ip",
        entity_key="203.0.113.88",
        risk_class="port_scanning",
        probability=0.95,
        signals=5,
    )
    service.approve(result["action"]["id"])
    assert service.action(result["action"]["id"])["state"] == "executed"

    # TTL ko past mein shift karo, phir expiry run karo.
    service.repo.update(result["action"]["id"], expires_at=0.0)
    rolled = service.expire_due()

    assert rolled == 1
    assert service.action(result["action"]["id"])["state"] == "rolled_back"
    assert len(runner.commands) == 4


def test_failed_command_attempts_cleanup(workdir) -> None:
    workdir.mode = "hard-containment"
    cfg = dict(workdir.prevention)
    defaults = dict(cfg.get("defaults") or {})
    defaults["dry_run"] = False
    cfg["defaults"] = defaults
    workdir.prevention = cfg

    runner = FakeRunner(fail_on=2)
    service = PreventionService(
        workdir,
        executor=ActionExecutor(dry_run=False, runner=runner, platform_name="Windows"),
    )
    result = service.propose(
        entity_type="source_ip",
        entity_key="203.0.113.99",
        risk_class="port_scanning",
        probability=0.95,
        signals=5,
    )
    approved = service.approve(result["action"]["id"])

    assert approved["ok"] is False
    assert approved["action"]["state"] == "failed"
    assert approved["action"]["result"]["cleanup"], "fail par inverse best-effort chalta hai"


# -------------------------------------------------------------- atomicity ----
def test_double_approve_executes_only_once(workdir) -> None:
    """Double request par action do baar execute na ho (atomic claim)."""
    workdir.mode = "hard-containment"
    cfg = dict(workdir.prevention)
    defaults = dict(cfg.get("defaults") or {})
    defaults["dry_run"] = False
    cfg["defaults"] = defaults
    workdir.prevention = cfg

    started = threading.Event()
    release = threading.Event()
    executed: list[list[str]] = []

    def blocking_runner(command: list[str]) -> dict:
        executed.append(command)
        started.set()
        release.wait(10)
        return {"returncode": 0, "stdout": "ok", "stderr": ""}

    service = PreventionService(
        workdir,
        executor=ActionExecutor(
            dry_run=False, runner=blocking_runner, platform_name="Windows"
        ),
    )
    result = service.propose(
        entity_type="source_ip",
        entity_key="203.0.113.120",
        risk_class="port_scanning",
        probability=0.95,
        signals=5,
    )
    action_id = result["action"]["id"]

    first: dict = {}
    worker = threading.Thread(
        target=lambda: first.setdefault("result", service.approve(action_id, actor="thread-a"))
    )
    worker.start()
    assert started.wait(10), "pehla approve execution tak pahuncha"

    second = service.approve(action_id, actor="thread-b")
    release.set()
    worker.join(10)

    assert first["result"]["ok"] is True
    assert first["result"]["action"]["state"] == "executed"
    assert second["ok"] is False
    assert second["code"] == "invalid_state"
    assert len(executed) == 2, "firewall block sirf ek baar (inbound+outbound) chala"
    assert service.action(action_id)["state"] == "executed"


def test_reject_and_rollback_are_single_shot(workdir) -> None:
    service, runner, _ = build_service(workdir, mode="hard-containment", dry_run=False)

    first = service.propose(
        entity_type="source_ip",
        entity_key="203.0.113.121",
        risk_class="port_scanning",
        probability=0.95,
        signals=5,
    )
    action_id = first["action"]["id"]
    assert service.reject(action_id, actor="a", note="false positive")["ok"] is True
    repeat_reject = service.reject(action_id, actor="b")
    assert repeat_reject["ok"] is False
    assert repeat_reject["code"] == "invalid_state"
    assert service.action(action_id)["state"] == "rejected"

    second = service.propose(
        entity_type="source_ip",
        entity_key="203.0.113.122",
        risk_class="port_scanning",
        probability=0.95,
        signals=5,
    )
    assert service.approve(second["action"]["id"], actor="a")["ok"] is True
    after_approve = len(runner.commands)
    assert service.rollback(second["action"]["id"], actor="a")["ok"] is True
    after_rollback = len(runner.commands)

    repeat_rollback = service.rollback(second["action"]["id"], actor="b")
    assert repeat_rollback["ok"] is False
    assert repeat_rollback["code"] == "invalid_state"
    assert len(runner.commands) == after_rollback > after_approve, "inverse dobara nahi chale"
    assert service.action(second["action"]["id"])["state"] == "rolled_back"


# ---------------------------------------------------------- stale recovery ----
def test_stale_executing_claim_is_recovered_but_fresh_one_is_not(workdir) -> None:
    """Crash ke baad atka `executing` claim timeout par resolve hona chahiye."""
    service, runner, _ = build_service(workdir, dry_run=True)
    stale = service.propose(
        entity_type="source_ip",
        entity_key="203.0.113.130",
        risk_class="port_scanning",
        probability=0.75,
        signals=2,
    )["action"]["id"]
    fresh = service.propose(
        entity_type="source_ip",
        entity_key="203.0.113.131",
        risk_class="port_scanning",
        probability=0.75,
        signals=2,
    )["action"]["id"]

    # Dono ko approve ke claim par le jao; ek ka claim purana (crash), dusra abhi ka.
    old_claim = now_ts() - 10_000
    assert service.repo.claim(
        stale, ("pending_approval",), "executing", decided_by="crash", decided_at=old_claim
    )
    assert service.repo.claim(
        fresh, ("pending_approval",), "executing", decided_by="live", decided_at=now_ts()
    )

    recovered = service.recover_stale()

    assert [row["id"] for row in recovered] == [stale]
    row = service.action(stale)
    assert row["state"] == "failed", "success assume nahi karte"
    assert row["decided_by"] == "auto-recovery"
    assert row["result"]["stale_recovery"]["previous_state"] == "executing"
    assert row["result"]["stale_recovery"]["claimed_at"] == old_claim
    assert runner.commands == [], "recovery koi command nahi chalata"

    # Fresh claim chhua nahi jata - chalti hui request par recovery nahi hoti.
    assert service.action(fresh)["state"] == "executing"

    # Stuck row ab terminal hai: retry 409 deta hai, par "already chal rahi hai" nahi.
    retry = service.approve(stale)
    assert retry["ok"] is False
    assert retry["code"] == "invalid_state"
    assert "already chal rahi hai" not in retry["detail"]


def test_stale_rolling_back_claim_resolves_to_rollback_failed(workdir) -> None:
    service, _, _ = build_service(workdir, mode="hard-containment", dry_run=False)
    result = service.propose(
        entity_type="source_ip",
        entity_key="203.0.113.132",
        risk_class="port_scanning",
        probability=0.95,
        signals=5,
    )
    action_id = result["action"]["id"]
    assert service.approve(action_id)["ok"] is True

    # Rollback chala lekin state save hone se pehle process mar gaya.
    assert service.repo.claim(
        action_id,
        ("executed",),
        "rolling_back",
        decided_by="crash",
        decided_at=now_ts() - 10_000,
    )
    maintained = service.maintain()

    assert maintained["stale_recovered"] == 1
    row = service.action(action_id)
    assert row["state"] == "rollback_failed"
    assert row["rolled_back_at"] is not None
    assert row["result"]["stale_recovery"]["resolved_state"] == "rollback_failed"

    repeat = service.rollback(action_id)
    assert repeat["ok"] is False
    assert repeat["code"] == "invalid_state"
