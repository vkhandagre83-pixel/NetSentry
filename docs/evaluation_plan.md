# Evaluation plan

Goal: prove NetSentry detects real attacks from Kali with acceptable false positives,
and produce numbers you can put in a report.

## 1. Baseline run (normal only)

* Run NetSentry for 30–60 minutes of normal work (browsing, DNS, updates, SSH, file copy).
* Let the anomaly model reach at least 300 vectors (`state: ready` on System health).
* Record `alerts` count. **Target: 0 critical, ≤ 2 low/medium** for ordinary activity.
* Export for the record: `GET /api/events/stats`, `GET /api/alerts`.

## 2. Attack matrix (one scenario at a time)

For each row of the Kali table in `README.md` §3:

1. Note `T0` (start time).
2. Run the attack for a bounded duration (≤ 60 s, keep floods to 10 s bursts).
3. Wait for the alert or 90 s, whichever first.
4. Record: alert id, `rule_id`, severity, `risk_score`, latency (`alert.ts - T0`),
   whether the entity (source IP / PID) was correct, evidence quality.
5. Mark **TP** (fired, correct entity), **FP** (fired, wrong cause), **FN** (nothing fired).

Minimum acceptance for Phase 1 on this lab:

| Metric | Target |
|---|---|
| TP rate over the 9 scenarios | ≥ 8/9 |
| Entity attribution correct (IP rules) | 100% |
| Entity attribution correct (process rules, admin run) | ≥ 60% |
| Median alert latency | ≤ 15 s |
| False positives during 60 min normal traffic | ≤ 3 |

## 3. Blind test

Repeat 3 scenarios without looking at the dashboard, then check afterwards whether the
alert list matches what you actually did. This catches "I saw it because I expected it".

## 4. Replay regression

`data/attack_runs/kali_sim_scan.pcap` (synthetic, 60 SYNs + 15 long DNS queries) is the
smoke test. After any rule or feature change:

```bash
.venv/Scripts/python run_netsentry.py replay --pcap data/attack_runs/kali_sim_scan.pcap
```

Expect `NS-RECON-001` and `NS-DNS-001`. If either disappears, the change regressed
detection.

## 5. Phase 2 metrics (implemented)

```bash
.venv/Scripts/python -m training.train_horizon_risk_models   # prints validation metrics
.venv/Scripts/python -m training.train_next_event_model      # prints top-1 / top-3
.venv/Scripts/python -m training.calibrate_thresholds        # writes models/thresholds.json
.venv/Scripts/python -m training.evaluate_models             # holdout, writes evaluation_report.json
```

* Model A: top-1 / top-3 accuracy.
* Model B: per-class precision, recall, F1, FPR.
* Split: 70/15/15 **by run**, scenario-stratified, so every scenario appears in train,
  validation and holdout (an alphabetical split would have put all port-scan runs in one
  bucket — it did, and it broke the first training run).

**Important honesty note:** these metrics come from *generated* lab traffic. They prove the
pipeline learns and serves, not that it detects your Kali box. Re-run
`evaluate_models` after adding real captures, and report both numbers separately.

## 6. What to write in the report

* Scenario table with TP/FP/FN and latency.
* Screenshot of the alert card + evidence for two scenarios (one IP rule, one process rule).
* Explicit list of limitations observed on the day (admin rights, interface, timing).
