"""Prevention service: propose -> (approve|reject) -> execute -> rollback.

State machine:

    pending_approval ──approve──► executing ──► simulated | executed | failed | unsupported
            │                         │
            └──reject──► rejected     └──rollback──► rolling_back ──► rolled_back | rollback_failed

Har state transition ek atomic DB compare-and-swap hai (`UPDATE ... WHERE
state IN (...)`), execution se *pehle* claim hota hai. Isliye double click, retry
ya do parallel requests mein action sirf ek baar execute/rollback hota hai;
dusri request `invalid_state` (409) paati hai.

Claim ke baad process crash ho jaye to row `executing` / `rolling_back` mein atak
jati hai. `recover_stale()` aise claims ko `stale_claim_seconds` ke baad resolve
karta hai - par outcome assume kiye bina (`executing` -> `failed`,
`rolling_back` -> `rollback_failed`, saath mein `result.stale_recovery` note).

`monitor-only` mode mein proposal hi create nahi hota (reason ke saath refuse).
Approval mandatory hai (config `require_approval_for_modes`) - isliye koi bhi
disruptive step bina human decision ke nahi chalta.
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
# Crash ke baad atke claim ka honest resolution: success assume nahi karte.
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
                "Mode monitor-only hai: decision engine proposals record nahi karta aur koi "
                "action execute nahi hota. `NETSENTRY_MODE=soft-prevention` ya "
                "hard-containment se prevention on hoti hai."
            )
        if self.dry_run:
            return (
                f"Mode {self.mode} active hai, lekin dry_run=true hai: approve karne par sirf "
                "planned commands record hote hain, execute nahi. Real containment ke liye "
                "config/prevention_policy.yaml mein dry_run: false karo."
            )
        return (
            f"Mode {self.mode} active hai aur dry_run=false: approved actions system par "
            "actually lagte hain (Windows firewall/QoS, psutil process ops)."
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
                    f"hourly limit reach ho gayi ({used}/{self.max_per_hour} actions last hour "
                    "mein) - config defaults.max_actions_per_hour"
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
                    f"'{chosen}' already {duplicate['state']} hai is entity par "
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
                    "reason": "action record DB mein likha nahi ja saka",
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
                row = self._execute(row or {}, actor="auto", note="approval required nahi thi")
            return {"created": True, "reason": None, "blockers": [], "decision": decision, "action": row}

    # --------------------------------------------------------------- decision --
    def _refuse(self, action_id: int, verb: str) -> dict[str, Any]:
        """Duplicate/deferred request ka jawab: 404 ya 409 (invalid_state)."""
        row = self.repo.get(action_id)
        if row is None:
            return {"ok": False, "code": "not_found", "detail": f"action #{action_id} nahi mila"}
        state = str(row["state"])
        detail = f"action #{action_id} ka state '{state}' hai - {verb} nahi ho sakta"
        if state in IN_FLIGHT_STATES:
            detail += (
                " (dusri request is action par already chal rahi hai; state khud update ho jayega)"
            )
        return {"ok": False, "code": "invalid_state", "detail": detail, "action": row}

    def approve(self, action_id: int, actor: str = "dashboard") -> dict[str, Any]:
        self.recover_stale()
        row = self.repo.get(action_id)
        if row is None:
            return {"ok": False, "code": "not_found", "detail": f"action #{action_id} nahi mila"}
        if row["state"] not in DECIDABLE_STATES:
            return self._refuse(action_id, "approve")
        # Claim pehle: sirf ek request pending_approval -> executing le ja sakti hai.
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
            "detail": None if ok else (updated or {}).get("reason", "execute fail"),
            "action": updated,
        }

    def reject(self, action_id: int, actor: str = "dashboard", note: str = "") -> dict[str, Any]:
        self.recover_stale()
        row = self.repo.get(action_id)
        if row is None:
            return {"ok": False, "code": "not_found", "detail": f"action #{action_id} nahi mila"}
        if row["state"] not in DECIDABLE_STATES:
            return self._refuse(action_id, "reject")
        updated = self.repo.claim(
            action_id,
            DECIDABLE_STATES,
            "rejected",
            decided_by=actor,
            decided_at=now_ts(),
            reason=note or row.get("reason") or "operator ne reject kiya",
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
            return {"ok": False, "code": "not_found", "detail": f"action #{action_id} nahi mila"}
        if row["state"] not in ROLLBACKABLE_STATES:
            return self._refuse(action_id, "rollback")
        if not self.policy.is_reversible(row["action"]):
            return {
                "ok": False,
                "code": "irreversible",
                "detail": (
                    f"'{row['action']}' reversible nahi hai (config actions."
                    f"{row['action']}.reversible=false) - ise undo nahi kiya ja sakta"
                ),
            }

        was_simulated = row["state"] == "simulated"
        # Claim pehle: executed/simulated se sirf ek request rolling_back le ja sakti hai.
        claimed = self.repo.claim(
            action_id,
            ROLLBACKABLE_STATES,
            ROLLING_BACK_STATE,
            decided_by=actor,
            # claim ka time - stale recovery isi par timeout check karta hai.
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
                    f"action #{action_id} ka rollback chala lekin state save nahi hua - "
                    "audit trail manually check karo"
                ),
            }
        return {
            "ok": not failed,
            "code": "rollback_failed" if failed else None,
            "detail": result.get("error") if failed else None,
            "action": updated,
        }

    def recover_stale(self, now: float | None = None) -> list[dict[str, Any]]:
        """Crash ke baad atke in-flight claims ko `stale_claim_seconds` par resolve karo.

        Claim execution se *pehle* likha jata hai. Agar process usi waqt mar jaye
        (crash, kill, power loss) to row hamesha `executing` / `rolling_back` mein atak
        jati hai - na execute hota hai, na rollback, aur `409` permanently rehta hai.
        Timeout ke baad ek atomic CAS se aise row ko terminal state par le jaate hain:

            executing    -> failed           (action laga ya nahi, pata nahi)
            rolling_back -> rollback_failed  (inverse chala ya nahi, pata nahi)

        Success assume nahi karte: jhootha "executed"/"rolled_back" audit trail se bhi
        bura hai. `result.stale_recovery` mein previous state, claim time aur timeout
        note jata hai, taaki operator manually verify kar sake.
        """
        current = now_ts() if now is None else float(now)
        cutoff = current - self.stale_seconds
        recovered: list[dict[str, Any]] = []
        for row in self.repo.stale_in_flight(cutoff):
            previous = str(row.get("state"))
            target = STALE_RESOLUTION.get(previous)
            if target is None:  # pragma: no cover - sirf in-flight states aate hain
                continue
            result = dict(row.get("result") or {})
            result["stale_recovery"] = {
                "previous_state": previous,
                "claimed_at": row.get("decided_at") or row.get("ts"),
                "recovered_at": current,
                "timeout_seconds": self.stale_seconds,
                "resolved_state": target,
                "note": (
                    f"claim {self.stale_seconds}s se zyada purana tha (crash/interrupt); "
                    "system ne outcome assume nahi kiya - action manually verify karo"
                ),
            }
            reason = str(row.get("reason") or "")
            reason = (
                f"stale claim {self.stale_seconds}s ke baad {previous} -> {target} "
                "resolve hua (outcome manually verify karo)"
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
            if claimed is None:  # koi dusri request pehle hi resolve kar chuki hai
                continue
            recovered.append(claimed)
            log.warning(
                "Stale claim #%s (%s, claimed_at=%s) timeout par %s resolve hua",
                row["id"],
                previous,
                row.get("decided_at"),
                target,
            )
        return recovered

    def maintain(self, now: float | None = None) -> dict[str, int]:
        """Periodic upkeep: stale claims resolve karo, phir TTL-expired rollback."""
        recovered = self.recover_stale(now)
        rolled = self.expire_due(now)
        return {"stale_recovered": len(recovered), "rolled_back": rolled}

    def expire_due(self, now: float | None = None) -> int:
        """TTL khatam hone par auto-rollback (capture loop se har 30s)."""
        rows = self.repo.expired(now or now_ts())
        rolled = 0
        for row in rows:
            result = self.rollback(row["id"], actor="auto-expiry", note="TTL expire ho gaya")
            if result.get("ok"):
                rolled += 1
                log.info("Action #%s TTL par auto-rolled back", row["id"])
        return rolled

    # ------------------------------------------------------------------- tick --
    def tick(self, forecast_result: dict[str, Any] | None) -> list[dict[str, Any]]:
        """Active forecasts se proposals banao (soft/hard mode mein hi)."""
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
            log.error("Action #%s fail: %s", action_id, result.get("error"))
        elif updated is None:  # pragma: no cover - DB write failure after claim
            log.error("Action #%s ka state save nahi hua (state=%s)", action_id, state)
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
