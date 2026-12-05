"""Prevention service: propose -> (approve|reject) -> execute -> rollback.

State machine:

    pending_approval ──approve──► executing ──► simulated | executed | failed | unsupported
            │                         │
            └──reject──► rejected     └──rollback──► rolling_back ──► rolled_back | rollback_failed

Every state transition is an atomic DB compare-and-swap (`UPDATE ... WHERE
state IN (...)`); the claim happens *before* execution. So with a double click, a
retry or two parallel requests the action executes/rolls back only once; the
second request receives `invalid_state` (409).

If the process crashes after the claim, the row stays stuck in `executing` /
`rolling_back`. `recover_stale()` resolves such claims after
`stale_claim_seconds` - without assuming the outcome (`executing` -> `failed`,
`rolling_back` -> `rollback_failed`, plus a `result.stale_recovery` note).

In `monitor-only` mode no proposal is created at all (refused with a reason).
Approval is mandatory (config `require_approval_for_modes`) - so no disruptive
step happens without a human decision.
"""

from __future__ import annotations

import platform
import threading
from typing import Any

from ..logging_setup import get_logger
from ..storage.action_repository import ACTIVE_STATES, IN_FLIGHT_STATES, ActionRepository
from ..utils import iso_from_ts, now_ts
from .decision_engine import DecisionEngine
from .executor import ActionExecutor
from .policy import PreventionPolicy

log = get_logger("prevention.service")

DECIDABLE_STATES = ("pending_approval",)
ROLLBACKABLE_STATES = ("executed", "simulated")
EXECUTING_STATE = "executing"
ROLLING_BACK_STATE = "rolling_back"
# Honest resolution of a claim stuck after a crash: we never assume success.
STALE_RESOLUTION = {EXECUTING_STATE: "failed", ROLLING_BACK_STATE: "rollback_failed"}


class PreventionService:
    def __init__(
        self,
        settings,
        executor: ActionExecutor | None = None,
        repository: ActionRepository | None = None,
        policy: PreventionPolicy | None = None,
        decision: DecisionEngine | None = None,
    ) -> None:
        self.settings = settings
        self.mode = str(getattr(settings, "mode", "monitor-only"))
        cfg = dict(getattr(settings, "prevention", {}) or {})

        if policy is None:
            from ..utils import local_ip_addresses

            policy = PreventionPolicy(cfg, self.mode, local_ip_addresses())
        self.policy = policy
        self.defaults = self.policy.defaults
        self.decision = decision or DecisionEngine(self.policy)
        self.executor = executor or ActionExecutor(
            dry_run=bool(self.defaults.get("dry_run", True)),
            platform_name=platform.system(),
        )
        self.repo = repository or ActionRepository()

        self.max_per_hour = int(self.defaults.get("max_actions_per_hour", 5) or 5)
        self.ttl_seconds = int(self.defaults.get("action_ttl_seconds", 900) or 900)
        self.stale_seconds = int(self.defaults.get("stale_claim_seconds", 180) or 180)
        auto = dict(self.defaults.get("auto_propose") or {})
        self.auto_propose_enabled = bool(auto.get("enabled", True))
        self.auto_cooldown = int(auto.get("cooldown_seconds", 300) or 300)
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ info --
    @property
    def enabled(self) -> bool:
        return self.policy.enabled

    @property
    def dry_run(self) -> bool:
        return bool(self.executor.dry_run)

    def status(self) -> dict[str, Any]:
        pending = self.repo.recent(limit=25, state="pending_approval")
        rows = self.repo.recent(limit=50)
        try:
            summary = self.repo.summary()
        except Exception:  # pragma: no cover - DB read failure
            summary = {}
        return {
            "enabled": self.enabled,
            "phase": 3,
            "mode": self.mode,
            "dry_run": self.dry_run,
            "reason": self._status_reason(),
            "pending_approvals": pending,
            "actions": rows,
            "summary": summary,
            "limits": {
                "max_actions_per_hour": self.max_per_hour,
                "action_ttl_seconds": self.ttl_seconds,
                "stale_claim_seconds": self.stale_seconds,
                "auto_propose": self.auto_propose_enabled,
                "auto_cooldown_seconds": self.auto_cooldown,
            },
        }

    def _status_reason(self) -> str:
        if self.mode == "monitor-only":
            return (
                "The mode is monitor-only: the decision engine records no proposals and "
                "no action executes. Enable prevention with `NETSENTRY_MODE=soft-prevention` "
                "or hard-containment."
            )
        if self.dry_run:
            return (
                f"Mode {self.mode} is active but dry_run=true: approval records planned "
                "commands only, nothing executes. For real containment set dry_run: false "
                "in config/prevention_policy.yaml."
            )
        return (
            f"Mode {self.mode} is active and dry_run=false: approved actions are actually "
            "applied to the system (Windows firewall/QoS, psutil process ops)."
        )

    # --------------------------------------------------------------- propose --
    def propose(
        self,
        *,
        entity_type: str,
        entity_key: str,
        risk_class: str,
        probability: float,
        signals: int = 0,
        action: str | None = None,
        alert_id: int | None = None,
        risk_score: float | None = None,
        target_pid: int | None = None,
        actor: str = "api",
        source: str = "manual",
    ) -> dict[str, Any]:
        decision = self.decision.decide(
            entity_type=entity_type,
            entity_key=entity_key,
            risk_class=risk_class,
            probability=probability,
            signals=signals,
            requested_action=action,
            target_pid=target_pid,
        )
        if not decision["allowed"]:
            reason = decision["blockers"][0]
            log.info("Proposal refuse: %s -> %s", entity_key, reason)
            return {
                "created": False,
                "reason": reason,
                "blockers": decision["blockers"],
                "decision": decision,
                "action": None,
            }

        chosen = str(decision["action"])
        with self._lock:
            used = self.repo.count_since(now_ts() - 3600, ACTIVE_STATES)
            if used >= self.max_per_hour:
                reason = (
                    f"hourly limit reached ({used}/{self.max_per_hour} actions in the last "
                    "hour) - config defaults.max_actions_per_hour"
                )
                return {
                    "created": False,
                    "reason": reason,
                    "blockers": [reason],
                    "decision": decision,
                    "action": None,
                }

            duplicate = self.repo.find_recent(
                entity_key, chosen, within_seconds=self.auto_cooldown
            )
            if duplicate is not None:
                reason = (
                    f"'{chosen}' is already {duplicate['state']} for this entity "
                    f"(#{duplicate['id']}, cooldown {self.auto_cooldown}s)"
                )
                return {
                    "created": False,
                    "reason": reason,
                    "blockers": [reason],
                    "decision": decision,
                    "action": None,
                }

            threshold = decision.get("threshold") or {}
            now = now_ts()
            row_id = self.repo.create(
                {
                    "ts": now,
                    "entity_type": entity_type,
                    "entity_key": entity_key,
                    "risk_class": risk_class,
                    "action": chosen,
                    "tier": decision.get("tier") or "",
                    "state": "pending_approval",
                    "reversible": decision.get("reversible", False),
                    "requires_approval": decision.get("requires_approval", True),
                    "dry_run": self.dry_run,
                    "probability": float(probability or 0.0),
                    "signals": int(signals or 0),
                    "min_probability": float(threshold.get("min_probability", 0.0)),
                    "min_signals": int(threshold.get("min_signals", 0)),
                    "risk_score": risk_score,
                    "alert_id": alert_id,
                    "title": f"{chosen} -> {entity_key}",
                    "reason": str(decision["rationale"][0]) if decision["rationale"] else "",
                    "rationale": decision["rationale"],
                    "source": source,
                    "requested_by": actor,
                    "target_ip": entity_key if entity_type == "source_ip" else None,
                    "target_pid": target_pid if entity_type == "process" else None,
                    "ttl_seconds": self.ttl_seconds,
                }
            )
            if not row_id:
                return {
                    "created": False,
                    "reason": "the action record could not be written to the DB",
                    "blockers": ["database_write_failed"],
                    "decision": decision,
                    "action": None,
                }

            row = self.repo.get(row_id)
            log.warning(
                "Action proposal #%s: %s %s on %s (tier=%s, P=%.2f)",
                row_id,
                chosen,
                decision.get("tier"),
                entity_key,
                decision.get("tier"),
                float(probability or 0.0),
            )
            if not decision.get("requires_approval", True):
                row = self._execute(row or {}, actor="auto", note="approval was not required")
            return {"created": True, "reason": None, "blockers": [], "decision": decision, "action": row}

    # --------------------------------------------------------------- decision --
    def _refuse(self, action_id: int, verb: str) -> dict[str, Any]:
        """Response for a duplicate/deferred request: 404 or 409 (invalid_state)."""
        row = self.repo.get(action_id)
        if row is None:
            return {"ok": False, "code": "not_found", "detail": f"action #{action_id} not found"}
        state = str(row["state"])
        detail = f"action #{action_id} is in state '{state}' - cannot {verb}"
        if state in IN_FLIGHT_STATES:
            detail += (
                " (another request is already in progress on this action; the state updates "
                "by itself)"
            )
        return {"ok": False, "code": "invalid_state", "detail": detail, "action": row}

    def approve(self, action_id: int, actor: str = "dashboard") -> dict[str, Any]:
        self.recover_stale()
        row = self.repo.get(action_id)
        if row is None:
            return {"ok": False, "code": "not_found", "detail": f"action #{action_id} not found"}
        if row["state"] not in DECIDABLE_STATES:
            return self._refuse(action_id, "approve")
        # Claim first: only one request can move pending_approval -> executing.
        claimed = self.repo.claim(
            action_id,
            DECIDABLE_STATES,
            EXECUTING_STATE,
            decided_by=actor,
            decided_at=now_ts(),
        )
        if claimed is None:
            return self._refuse(action_id, "approve")
        updated = self._execute(claimed, actor=actor)
        ok = bool(updated) and updated.get("state") in ("executed", "simulated")
        return {
            "ok": ok,
            "code": None if ok else "execution_failed",
            "detail": None if ok else (updated or {}).get("reason", "execute failed"),
            "action": updated,
        }

    def reject(self, action_id: int, actor: str = "dashboard", note: str = "") -> dict[str, Any]:
        self.recover_stale()
        row = self.repo.get(action_id)
        if row is None:
            return {"ok": False, "code": "not_found", "detail": f"action #{action_id} not found"}
        if row["state"] not in DECIDABLE_STATES:
            return self._refuse(action_id, "reject")
        updated = self.repo.claim(
            action_id,
            DECIDABLE_STATES,
            "rejected",
            decided_by=actor,
            decided_at=now_ts(),
            reason=note or row.get("reason") or "rejected by the operator",
        )
        if updated is None:
            return self._refuse(action_id, "reject")
        return {"ok": True, "action": updated}

    def rollback(
        self, action_id: int, actor: str = "dashboard", note: str = ""
    ) -> dict[str, Any]:
        self.recover_stale()
        row = self.repo.get(action_id)
        if row is None:
            return {"ok": False, "code": "not_found", "detail": f"action #{action_id} not found"}
        if row["state"] not in ROLLBACKABLE_STATES:
            return self._refuse(action_id, "rollback")
        if not self.policy.is_reversible(row["action"]):
            return {
                "ok": False,
                "code": "irreversible",
                "detail": (
                    f"'{row['action']}' is not reversible (config actions."
                    f"{row['action']}.reversible=false) - it cannot be undone"
                ),
            }

        was_simulated = row["state"] == "simulated"
        # Claim first: only one request can move executed/simulated -> rolling_back.
        claimed = self.repo.claim(
            action_id,
            ROLLBACKABLE_STATES,
            ROLLING_BACK_STATE,
            decided_by=actor,
            # claim time - stale recovery uses it for the timeout check.
            decided_at=now_ts(),
        )
        if claimed is None:
            return self._refuse(action_id, "rollback")

        result = self.executor.rollback(claimed.get("plan") or {}, simulate=was_simulated)
        output = list((claimed.get("result") or {}).get("output", []))
        plain = [item if isinstance(item, str) else item.get("command", str(item)) for item in output]
        plain += [item if isinstance(item, str) else item.get("command", str(item)) for item in result.get("output", [])]
        failed = result.get("status") == "failed"
        updated = self.repo.update(
            action_id,
            state="rollback_failed" if failed else "rolled_back",
            rolled_back_at=now_ts(),
            decided_by=actor,
            result={
                **(claimed.get("result") or {}),
                "rollback": result,
                "rollback_note": note or ("dry_run" if was_simulated else ""),
                "output": plain,
            },
            reason=note or claimed.get("reason"),
        )
        if updated is None:
            return {
                "ok": False,
                "code": "state_write_failed",
                "detail": (
                    f"action #{action_id} rollback ran but the state was not saved - "
                    "check the audit trail manually"
                ),
            }
        return {
            "ok": not failed,
            "code": "rollback_failed" if failed else None,
            "detail": result.get("error") if failed else None,
            "action": updated,
        }

    def recover_stale(self, now: float | None = None) -> list[dict[str, Any]]:
        """Resolve in-flight claims stuck after a crash at `stale_claim_seconds`.

        The claim is written *before* execution. If the process dies at that moment
        (crash, kill, power loss) the row stays stuck in `executing` / `rolling_back`
        forever - neither executed nor rolled back, and `409` persists. After the
        timeout an atomic CAS moves such a row to a terminal state:

            executing    -> failed           (unknown whether the action was applied)
            rolling_back -> rollback_failed  (unknown whether the inverse ran)

        We never assume success: a false "executed"/"rolled_back" is worse than an
        honest audit trail. `result.stale_recovery` records the previous state, the
        claim time and the timeout so the operator can verify manually.
        """
        current = now_ts() if now is None else float(now)
        cutoff = current - self.stale_seconds
        recovered: list[dict[str, Any]] = []
        for row in self.repo.stale_in_flight(cutoff):
            previous = str(row.get("state"))
            target = STALE_RESOLUTION.get(previous)
            if target is None:  # pragma: no cover - only in-flight states reach here
                continue
            result = dict(row.get("result") or {})
            result["stale_recovery"] = {
                "previous_state": previous,
                "claimed_at": row.get("decided_at") or row.get("ts"),
                "recovered_at": current,
                "timeout_seconds": self.stale_seconds,
                "resolved_state": target,
                "note": (
                    f"claim was older than {self.stale_seconds}s (crash/interrupt); "
                    "the system did not assume an outcome - verify the action manually"
                ),
            }
            reason = str(row.get("reason") or "")
            reason = (
                f"stale claim resolved {previous} -> {target} after {self.stale_seconds}s "
                "(verify the outcome manually)"
                + (f" | {reason}" if reason else "")
            )
            claimed = self.repo.claim(
                int(row["id"]),
                (previous,),
                target,
                result=result,
                reason=reason,
                decided_by="auto-recovery",
                rolled_back_at=current
                if previous == ROLLING_BACK_STATE
                else row.get("rolled_back_at"),
            )
            if claimed is None:  # another request already resolved it
                continue
            recovered.append(claimed)
            log.warning(
                "Stale claim #%s (%s, claimed_at=%s) resolved to %s on timeout",
                row["id"],
                previous,
                row.get("decided_at"),
                target,
            )
        return recovered

    def maintain(self, now: float | None = None) -> dict[str, int]:
        """Periodic upkeep: resolve stale claims, then roll back TTL-expired actions."""
        recovered = self.recover_stale(now)
        rolled = self.expire_due(now)
        return {"stale_recovered": len(recovered), "rolled_back": rolled}

    def expire_due(self, now: float | None = None) -> int:
        """Auto-rollback on TTL expiry (from the capture loop every 30s)."""
        rows = self.repo.expired(now or now_ts())
        rolled = 0
        for row in rows:
            result = self.rollback(row["id"], actor="auto-expiry", note="TTL expired")
            if result.get("ok"):
                rolled += 1
                log.info("Action #%s auto-rolled back on TTL", row["id"])
        return rolled

    # ------------------------------------------------------------------- tick --
    def tick(self, forecast_result: dict[str, Any] | None) -> list[dict[str, Any]]:
        """Create proposals from active forecasts (soft/hard mode only)."""
        if not self.enabled or not self.auto_propose_enabled:
            return []
        created: list[dict[str, Any]] = []
        for entry in (forecast_result or {}).get("active", [])[:10]:
            result = self.propose(
                entity_type=str(entry.get("entity_type", "source_ip")),
                entity_key=str(entry.get("entity_key", "")),
                risk_class=str(entry.get("risk_class", "")),
                probability=float(entry.get("probability", 0.0)),
                signals=int(entry.get("signals", 0)),
                risk_score=float(entry.get("priority", 0.0)) or None,
                actor="forecast",
                source="forecast",
            )
            if result.get("created"):
                created.append(result["action"])
        return created

    # ---------------------------------------------------------------- execute --
    def _execute(self, row: dict[str, Any], actor: str, note: str = "") -> dict[str, Any] | None:
        action_id = int(row.get("id") or 0)
        plan = self.executor.plan(
            action=str(row.get("action") or ""),
            target_ip=row.get("target_ip") or row.get("entity_key"),
            target_pid=row.get("target_pid"),
            rule_tag=f"NetSentry-{action_id}",
        )
        result = self.executor.execute(plan)
        now = now_ts()
        state = str(result.get("status", "failed"))
        updated = self.repo.update(
            action_id,
            state=state,
            plan=plan,
            result=result,
            decided_by=actor,
            decided_at=now,
            executed_at=now if state in ("executed", "simulated") else None,
            expires_at=(now + row.get("ttl_seconds", self.ttl_seconds))
            if state == "executed"
            else None,
            reason=note or row.get("reason") or "",
        )
        if state == "failed":
            log.error("Action #%s failed: %s", action_id, result.get("error"))
        elif updated is None:  # pragma: no cover - DB write failure after claim
            log.error("Action #%s state was not saved (state=%s)", action_id, state)
        else:
            log.warning("Action #%s %s (dry_run=%s)", action_id, state, self.dry_run)
        return updated

    # ------------------------------------------------------------------ views --
    def action(self, action_id: int) -> dict[str, Any] | None:
        return self.repo.get(action_id)

    def policy_payload(self) -> dict[str, Any]:
        payload = self.policy.as_payload()
        payload["dry_run"] = self.dry_run
        payload["limits"] = {
            "max_actions_per_hour": self.max_per_hour,
            "action_ttl_seconds": self.ttl_seconds,
            "stale_claim_seconds": self.stale_seconds,
            "auto_propose": self.auto_propose_enabled,
            "auto_cooldown_seconds": self.auto_cooldown,
        }
        payload["status_reason"] = self._status_reason()
        return payload

    def pending(self) -> list[dict[str, Any]]:
        return self.repo.recent(limit=50, state="pending_approval")

    def iso(self, ts: float | None) -> str | None:
        return iso_from_ts(ts)
