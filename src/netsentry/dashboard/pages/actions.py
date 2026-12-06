"""Response actions: approval queue, executed actions, rollback and live policy."""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

SRC = Path(__file__).resolve().parents[3]
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.dashboard import api_client, components  # noqa: E402


def api_client_time(ts: float | None) -> str:
    """Epoch -> local date/time (for audit rows)."""
    if not ts:
        return ""
    from datetime import datetime, timezone

    return datetime.fromtimestamp(float(ts), tz=timezone.utc).astimezone().strftime("%d-%b %H:%M:%S")


components.page_setup(
    "Response actions",
    "🛠️",
    "Approval queue, real execution, rollback and the policy that gates every action",
)
components.sidebar_footer()

payload = api_client.actions()
if not components.api_guard(payload):
    st.stop()

mode = payload.get("mode", "monitor-only")
components.mode_banner(mode)

summary = payload.get("summary", {}) or {}
limits = payload.get("limits", {}) or {}
components.kpi_grid(
    [
        ("Pending approvals", summary.get("pending", 0), "needs a human decision", components.WARN, "bell"),
        ("Executed", summary.get("executed", 0), "applied to the system", components.GOOD, "shield-check"),
        ("Simulated", summary.get("simulated", 0), "planned under dry_run", components.ACCENT, "activity"),
        ("Rolled back", summary.get("rolled_back", 0), "TTL expiry or manual undo", "#a78bfa", "archive"),
    ]
)
if payload.get("reason"):
    st.caption(payload["reason"])

if not payload.get("enabled", False):
    st.info(
        "Prevention is off. Set `NETSENTRY_MODE=soft-prevention` (reversible) or "
        "`hard-containment` (disruptive, after approval) and restart."
    )

# ------------------------------------------------------------- approvals -----
pending = payload.get("pending_approvals", []) or []
with components.panel(f"Pending approvals ({len(pending)})", "approve or reject"):
    if not pending:
        components.empty_state("No action is waiting for approval.")
    for item in pending:
        header = (
            f"#{item['id']} · {item['action']} → {item['entity_key']} "
            f"| tier {item['tier'] or 'n/a'} | P={item['probability']:.2f} | {item['risk_class']}"
        )
        with st.expander(header, expanded=True):
            cols = st.columns(4)
            cols[0].metric("Probability", f"{item['probability']:.2f}")
            cols[1].metric("Signals", item["signals"])
            cols[2].metric("Reversible", "yes" if item["reversible"] else "no")
            cols[3].metric("TTL", f"{int(item.get('ttl_seconds') or 0) // 60}m")
            st.caption(
                f"Source `{item.get('source', 'manual')}` · requested by "
                f"`{item.get('requested_by', '')}` · dry_run `{str(item.get('dry_run')).lower()}`"
            )
            for line in item.get("rationale", []) or []:
                st.markdown(f"- {line}")
            if item.get("reason"):
                st.caption(item["reason"])

            plan = item.get("plan") or {}
            if plan.get("note"):
                st.info(plan["note"])

            approve_col, reject_col = st.columns(2)
            if approve_col.button("Approve & execute", key=f"approve-{item['id']}", type="primary"):
                result = api_client.approve_action(item["id"])
                if "error" in result:
                    st.error(f"Approve failed: {result['error']} - {result.get('detail', '')}")
                else:
                    st.success(f"Action #{item['id']} → {result['action']['state']}")
                    st.rerun()
            if reject_col.button("Reject", key=f"reject-{item['id']}"):
                result = api_client.reject_action(item["id"], note="operator rejected")
                if "error" in result:
                    st.error(f"Reject failed: {result['error']} - {result.get('detail', '')}")
                else:
                    st.warning(f"Action #{item['id']} rejected")
                    st.rerun()

# ------------------------------------------------------------- manual --------
policy = api_client.action_policy()
if "error" in policy:
    st.caption(f"Policy failed to load: {policy.get('error')}")
    policy = {}

class_options = sorted((policy.get("thresholds") or {}).keys())
action_options = sorted((policy.get("actions") or {}).keys())

with components.panel("Manual proposal", "add your own test case"):
    with st.form("propose-action"):
        row1 = st.columns(2)
        entity_type = row1[0].selectbox("Entity type", ["source_ip", "process"])
        entity_key = row1[1].text_input("Entity", placeholder="203.0.113.9 or chrome.exe")

        row2 = st.columns(3)
        risk_class = row2[0].selectbox("Risk class", class_options or ["port_scanning"])
        probability = row2[1].slider("Forecast probability", 0.0, 1.0, 0.80, 0.01)
        signals = row2[2].number_input("Independent signals", 0, 20, 3)

        row3 = st.columns(2)
        action_choice = row3[0].selectbox("Action", ["auto"] + action_options)
        pid = row3[1].number_input("PID (process only)", 0, 2_000_000, 0)

        submitted = st.form_submit_button("Add to approval queue")

    if submitted:
        result = api_client.propose_action(
            {
                "entity_type": entity_type,
                "entity_key": entity_key.strip(),
                "risk_class": risk_class,
                "probability": float(probability),
                "signals": int(signals),
                "action": None if action_choice == "auto" else action_choice,
                "target_pid": int(pid) or None,
                "actor": "dashboard",
                "source": "manual",
            }
        )
        if "error" in result:
            st.error(f"Proposal failed: {result['error']} - {result.get('detail', '')}")
        elif result.get("created"):
            st.success(f"Proposal #{result['action']['id']} is in the approval queue.")
            st.rerun()
        else:
            st.warning(result.get("reason", "The proposal was refused"))

# ------------------------------------------------------------- history -------
rows = payload.get("actions", []) or []
with components.panel("Audit trail", "every decision and the commands behind it"):
    if rows:
        st.dataframe(
            [
                {
                    "id": row["id"],
                    "time": api_client_time(row["ts"]),
                    "action": row["action"],
                    "target": row["entity_key"],
                    "tier": row["tier"],
                    "state": row["state"],
                    "reversible": "yes" if row["reversible"] else "no",
                    "dry run": "yes" if row["dry_run"] else "no",
                    "by": row.get("decided_by") or row.get("requested_by") or "",
                }
                for row in rows
            ],
            width="stretch",
            hide_index=True,
        )
    else:
        components.empty_state("No action has been recorded yet.")

rollbackable = [
    row for row in rows if row["state"] in ("executed", "simulated") and row["reversible"]
]
if rollbackable:
    with components.panel("Rollback available", "the inverse commands are saved in the audit trail"):
        for row in rollbackable:
            with st.expander(f"#{row['id']} {row['action']} → {row['entity_key']} ({row['state']})"):
                commands = [
                    item if isinstance(item, str) else item.get("command", "")
                    for item in (row.get("result", {}) or {}).get("output", [])
                ]
                if commands:
                    st.code("\n".join(commands), language="text")
                if row.get("expires_at"):
                    st.caption(f"Auto-rollback TTL: {api_client_time(row['expires_at'])}")
                if st.button("Rollback now", key=f"rollback-{row['id']}"):
                    result = api_client.rollback_action(row["id"], note="manual rollback")
                    if "error" in result:
                        st.error(f"Rollback failed: {result['error']} - {result.get('detail', '')}")
                    else:
                        st.success(f"Action #{row['id']} rolled back")
                        st.rerun()

# ------------------------------------------------------------- policy --------
if policy:
    actions = policy.get("actions", {}) or {}
    thresholds = policy.get("thresholds", {}) or {}
    allowlist = policy.get("allowlist", {}) or {}

    left, right = st.columns([3, 2])
    with left:
        with components.panel("Action reversibility", "what may run in which mode"):
            if actions:
                components.table(
                    ["action", "reversible", "execution", "impact", "allowed in"],
                    [
                        [
                            name,
                            "yes" if cfg.get("reversible") else "no",
                            cfg.get("executor", "automated"),
                            cfg.get("impact"),
                            ", ".join(cfg.get("allowed_in", [])),
                        ]
                        for name, cfg in actions.items()
                    ],
                    mono=(0,),
                )
            else:
                components.empty_state("The policy has no action entry.")
    with right:
        with components.panel("Guard rails", "caps and limits"):
            components.table(
                ["limit", "value"],
                [
                    ["Hourly cap", f"{limits.get('max_actions_per_hour', 0)} actions"],
                    ["Action TTL", f"{limits.get('action_ttl_seconds', 0)}s"],
                    ["Auto propose", str(limits.get("auto_propose")).lower()],
                    ["Dry run", str(policy.get("dry_run")).lower()],
                ],
                numeric=(1,),
            )

    with components.panel("Per-class prevention thresholds", "forecast probability and signals required"):
        if thresholds:
            components.table(
                ["risk class", "soft", "hard"],
                [
                    [
                        name.replace("_", " "),
                        f"{cfg.get('soft', {}).get('min_probability', 0) * 100:.0f}% / "
                        f"{cfg.get('soft', {}).get('min_signals', 0)} signals",
                        f"{cfg.get('hard', {}).get('min_probability', 0) * 100:.0f}% / "
                        f"{cfg.get('hard', {}).get('min_signals', 0)} signals",
                    ]
                    for name, cfg in thresholds.items()
                ],
            )
        else:
            components.empty_state("No thresholds configured.")

    with components.panel("Allowlist", "never touched, whatever the forecast says"):
        cols = st.columns(2)
        with cols[0]:
            st.caption("Processes")
            components.table(["process"], [[name] for name in allowlist.get("processes", [])], mono=(0,))
        with cols[1]:
            st.caption("Always-allowed IPs")
            components.table(["ip"], [[ip] for ip in allowlist.get("always_allowed_ips", [])], mono=(0,))
