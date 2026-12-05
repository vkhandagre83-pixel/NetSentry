# User guide

## Daily use

```bash
# terminal 1 - sensor + API
.venv/Scripts/python run_netsentry.py run

# terminal 2 - dashboard
.venv/Scripts/python -m streamlit run src/netsentry/dashboard/app.py
```

Watch order: **Live events** (is traffic arriving?) → **Alerts** (what fired and why) →
**Flow explorer** (who talked to whom) → **System health** (capture/queue/anomaly state).

**Token auth (optional):** set `NETSENTRY_API_TOKEN` in `.env` or the environment and use
the same value in both terminals. The API then requires a bearer token on every `/api/*`
call (health and docs stay public), and the dashboard sends it automatically. Without a
token, run on loopback only.

Page URLs for bookmarking (base `http://127.0.0.1:8501`): `/` is the live overview (the
default page), then `/alerts`, `/flows`, `/forecasts`, `/live-events`, `/processes`,
`/system-health`, `/actions`.

## Reading an alert

Each alert card shows four numbers:

* **risk** — 0–100 after fusion (this is the one that matters)
* **rule** — YAML rule score (severity base + how far thresholds were exceeded)
* **anomaly** — Isolation Forest score (0 while the model is warming up)
* **forecast** — Model B horizon risk (0–100), fused into the risk score; 0 while the forecasting models are not loaded

Then the conditions table (`feature`, `op`, `threshold`, `observed`) — that is exactly why
the rule fired, so you can judge a false positive yourself without reading code.

## Tuning

**Too noisy?** Raise thresholds or `min_events` in `config/detection_rules.yaml`, or raise
`alert_cooldown_seconds` in `config/settings.yaml`.

**Missing attacks?** Lower `min_events` / thresholds, or ask me to add a rule for the
specific technique. Check `System health → Capture` first: if `packets_seen` is not rising,
the problem is the interface, not the rule.

**Wrong interface?** `run_netsentry.py interfaces`, then set `capture.interface` or
`capture.ip_hint` in `config/capture.yaml`.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `capture_errors` rising, `PermissionError` | Npcap restricted / no driver access | run the terminal as Administrator; reinstall Npcap with "restrict to admins" unchecked |
| `packets_seen` stays 0 | wrong interface selected | check `interfaces`, set `ip_hint` to your lab IP |
| Dashboard says API unreachable | sensor not running, or port changed | start `run`; check `NETSENTRY_API_PORT` |
| `queue_dropped` rising fast | burst traffic overrunning the processor | raise `runtime.queue_maxsize`, or lower `snaplen`/filter noise out |
| No process names in alerts | non-admin socket visibility | run elevated |
| Anomaly score always 0 | model warming up | wait for 300 feature vectors, or lower `detection.anomaly.min_samples` |
| Alerts repeat every minute | cooldown too short | raise `cooldown_seconds` on the rule |

## Data management

```bash
# where everything is
data/netsentry.db        # SQLite
data/baseline/           # destination baseline JSON
data/attack_runs/        # your pcaps
logs/netsentry.log       # rotated, 10MB x5
models/anomaly_model.joblib

# start fresh
rm -f data/netsentry.db* models/anomaly_model.joblib data/baseline/*.json
```

Retention is automatic (7 days by default) for flows/host samples/health.

## Response actions (Phase 3)

Prevention defaults to `monitor-only` — nothing is blocked or killed. To enable it, set
`mode: soft-prevention` (reversible actions) or `mode: hard-containment` (disruptive) in
`config/prevention_policy.yaml`; `NETSENTRY_MODE` can override it. With `dry_run: true`
(default) even after approval only planned commands are saved; a real firewall/QoS change
needs `dry_run: false` + an **elevated terminal**.

Dashboard → **Response actions**:

1. **Pending approvals** — probability, signals, tier, plan and rationale for every
   proposal. Use `Approve & execute` or `Reject`. Nothing executes without a decision.
2. **Manual proposal** — pick the entity (IP or process + PID), risk class, probability and
   signals. If the thresholds are not met, the API refuses with a reason.
3. **Recent actions** — state (`pending_approval`, `executing`, `executed`, `simulated`,
   `rolling_back`, `rolled_back`, `failed`, `unsupported`), dry-run flag, approver, and a
   **Rollback now** button for executed actions.
4. **Policy** — action reversibility, execution mode (`automated` / `manual`), per-class
   soft/hard thresholds, hourly cap, TTL, stale-claim timeout, allowlist.

Approve, reject and rollback are atomic: every transition is a DB compare-and-swap and the
claim happens before execution, so a double click or two parallel requests execute the
action only once — the second request receives `409` (the state has already changed).

If the process crashes after the claim, the row stays stuck in `executing` or
`rolling_back`. Rows older than `defaults.stale_claim_seconds` (default 180s) resolve
automatically to `failed` / `rollback_failed` (details in `result.stale_recovery`), but the
system never assumes the outcome — verify the firewall/QoS state manually.

Safety rails: no action is applied to allowlisted processes (`lsass.exe`, `services.exe`,
…), loopback, multicast or the sensor's own IP. The hourly cap and duplicate cooldown come
from config. `process_terminate` is irreversible — rollback refuses it. `host_isolate` is
not scripted (sensor lock-out risk): the config marks it `executor: manual` /
`reversible: false`, approval returns the `unsupported` state, and you follow the manual
runbook.

## Acceptance evaluation (Phase 4)

`run_netsentry.py evaluate` replays labelled pcaps through the **real pipeline**
and produces an acceptance report against `config/evaluation.yaml`:

```bash
.venv/Scripts/python run_netsentry.py evaluate --limit 1 --out data/evaluation/report.md
.venv/Scripts/python run_netsentry.py evaluate --scenario normal --limit 1 --speed 1.0
.venv/Scripts/python run_netsentry.py evaluate --pcap data/kali_scan.pcap --label port_scan
```

The report shows the per-run outcome (TP / FN / clean / false_positive / skipped), fired
rules, latency and entity attribution, with the PASS/FAIL verdict at the top. Exit code `0`
= pass, `1` = fail (useful for scripts).

Keep two things in mind: fast replay (`--speed 0`) compresses activity, so a volume-based
rule can fire on a benign run — confirm with `--speed 1.0` before recording it as a real
false positive. And process-entity rules show up as `skipped` in replay, because they need
elevated live capture.

## Safe use

Monitor-only is the default; check `dry_run` and the allowlist before enabling prevention,
real actions need an elevated terminal, and run attacks only against your own hosts.
