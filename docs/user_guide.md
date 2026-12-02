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

## Safe use

It is monitor-only right now: nothing is blocked, killed or isolated. Keep it that way
until you explicitly ask for Phase 3, and only test attacks against hosts you own.
