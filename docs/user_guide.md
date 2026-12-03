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

**Token auth (optional):** `.env` ya env me `NETSENTRY_API_TOKEN` set karo aur dono
terminals me wahi value rakho. API har `/api/*` call par bearer token maangega (health aur
docs public), dashboard token khud bhejta hai. Token na ho to sirf loopback par chalao.

Page URLs bookmark ke liye: `/overview`, `/alerts`, `/flows`, `/forecasts`,
`/live-events`, `/processes`, `/system-health`, `/actions` (base `http://127.0.0.1:8501`).

## Reading an alert

Each alert card shows four numbers:

* **risk** — 0–100 after fusion (this is the one that matters)
* **rule** — YAML rule score (severity base + how far thresholds were exceeded)
* **anomaly** — Isolation Forest score (0 while the model is warming up)
* **forecast** — Model B horizon risk (0–100), fused into the risk score; 0 jab forecasting models load nahi hue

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

Prevention default `monitor-only` hai — kuch block/kill nahi hota. On karne ke liye
`config/prevention_policy.yaml` mein `mode: soft-prevention` (reversible actions) ya
`mode: hard-containment` (disruptive) set karo aur `NETSENTRY_MODE` se override kar sakte
ho. `dry_run: true` (default) par approve karne ke baad bhi sirf planned commands save
hote hain; real firewall/QoS change ke liye `dry_run: false` + **elevated terminal**.

Dashboard → **Response actions**:

1. **Pending approvals** — har proposal ka probability, signals, tier, plan aur rationale.
   `Approve & execute` ya `Reject`. Bina decision kuch execute nahi hota.
2. **Manual proposal** — entity (IP ya process + PID), risk class, probability, signals
   choose karo. Thresholds meet na ho to API reason ke saath refuse karta hai.
3. **Recent actions** — state (`pending_approval`, `executing`, `executed`, `simulated`,
   `rolling_back`, `rolled_back`, `failed`, `unsupported`), dry-run flag, approver, aur
   executed actions ke liye **Rollback now** button.
4. **Policy** — action reversibility, execution mode (`automated` / `manual`), per-class
   soft/hard thresholds, hourly cap, TTL, stale-claim timeout, allowlist.

Approve, reject aur rollback atomic hain: har transition ek DB compare-and-swap hai aur
execution se pehle claim hota hai, isliye double click ya do parallel requests par action
sirf ek baar execute hota hai — dusri request `409` (state already badal chuka) paati hai.

Agar process claim ke baad crash ho jaye, to row `executing` ya `rolling_back` mein atak
jati hai. `defaults.stale_claim_seconds` (default 180s) se purani aisi row automatically
`failed` / `rollback_failed` par resolve ho jati hai (`result.stale_recovery` mein detail),
par system outcome assume nahi karta — action laga ya nahi, firewall/QoS state manually
verify karo.

Safety rails: allowlisted processes (`lsass.exe`, `services.exe`, …), loopback,
multicast aur sensor ke apne IP par action nahi lagta. Hourly cap aur duplicate cooldown
config se aate hain. `process_terminate` irreversible hai — rollback refuse karta hai.
`host_isolate` script se nahi chalta (sensor lock-out risk): config mein woh
`executor: manual` / `reversible: false` marked hai, approve karne par `unsupported` state
aati hai aur manual runbook follow karna hota hai.

## Acceptance evaluation (Phase 4)

`run_netsentry.py evaluate` labelled pcaps ko **asli pipeline** se replay karta hai
aur `config/evaluation.yaml` ke against acceptance report deta hai:

```bash
.venv/Scripts/python run_netsentry.py evaluate --limit 1 --out data/evaluation/report.md
.venv/Scripts/python run_netsentry.py evaluate --scenario normal --limit 1 --speed 1.0
.venv/Scripts/python run_netsentry.py evaluate --pcap data/kali_scan.pcap --label port_scan
```

Report mein per-run outcome (TP / FN / clean / false_positive / skipped), fired rules,
latency aur entity attribution hota hai, aur sabse upar PASS/FAIL verdict. Exit code `0`
= pass, `1` = fail (scripts ke liye).

Do baatein yaad rakho: fast replay (`--speed 0`) activity ko compress karta hai, isliye
benign run par volume-based rule fire ho sakta hai — real false positive likhne se pehle
`--speed 1.0` se confirm karo. Aur process-entity rules replay mein `skipped` aate hain,
kyunki unke liye elevated live capture chahiye.

## Safe use

Monitor-only default hai; prevention on karne se pehle `dry_run` aur allowlist check karo,
real actions ke liye elevated terminal chahiye, aur attacks sirf apne hosts par chalao.
