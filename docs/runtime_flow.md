# NetSentry runtime flow — implementation map

The 10-step cycle from the design document, and where each step lives in code today.

| Step | Design intent | Implementation | Status |
|---|---|---|---|
| 01 Start + config | load interface, filter, DB, rules, policy; default monitor-only | `settings.load_settings()`, `NetSentryRuntime.__init__`, `Sniffer.resolve_interface` | ✅ |
| 02 Parse packets | Scapy → metadata only, body discarded, DNS/HTTP/TLS selected | `capture/packet_parser.py` (`snaplen` 128, redaction, truncation) | ✅ |
| 03 Group into flows | 5-tuple grouping, bytes both directions, bounded | `capture/flow_aggregator.py` (idle 30s, max 300s, evict at 50k) | ✅ |
| 04 Sample host | psutil sockets, PID, start time, CPU/mem every 2–5s | `host/socket_collector.py`, `host/process_collector.py` | ✅ |
| 05 Correlate | local/remote endpoint + proto + time window → PID | `correlation/correlation_engine.py` (`SocketTable`) | ✅ (admin improves coverage) |
| 06 Features + history | rates, unique ports/dests, DNS, interval regularity, last N events | `features/feature_engine.py`, `correlation/sequence_builder.py` | ✅ (sequence recorded, consumed in Phase 2) |
| 07 Rules + anomaly | YAML conditions + Isolation Forest, both 0–100 | `detection/rule_engine.py`, `detection/anomaly_detector.py` | ✅ |
| 08 Model A next event | last 10–20 events → next class + probability | `forecasting/next_event_model.py` | ✅ |
| 09 Model B horizon risk | per-class probability over the horizon | `forecasting/horizon_risk_model.py` | ✅ |
| 10 Effective thresholds | asset profile + min probability + min signals → active/watchlist | `forecasting/threshold_service.py` | ✅ |
| 11 Resolve thresholds | per class + asset sensitivity | `ThresholdService.resolve()` + `models/thresholds.json` | ✅ |
| 12 Priority ranking | 0.50·P + 0.25·base + 0.15·evidence + 0.10·asset | `forecasting/priority_service.py` | ✅ |
| 13 Risk + severity | 0.40·rule + 0.30·anomaly + 0.30·forecast, bands | `risk/risk_engine.py`, `risk/severity_engine.py` | ✅ |
| 14 Explainable alert | rule, deviation, evidence, reason | `detection/evidence_builder.py`, `risk/explanation_engine.py` | ✅ |
| 15 Choose response | least disruptive, mode + policy gated | `prevention/policy.py`, `prevention/decision_engine.py` (escalation ladder + thresholds) | ✅ (dry-run default) |
| 16 Apply after approval | approval queue, scope validation | `prevention/service.py` (claim-first state machine), `prevention/executor.py` (`netsh`/PowerShell/psutil plans) | ✅ (real execution needs elevated terminal) |
| 17 Audit + rollback | action record, expiry, manual undo | `storage/action_repository.py`, `actions` table, TTL auto-rollback + stale-claim recovery | ✅ |
| 18 Evidence + views | linked IDs, dashboard + REST | `api/`, `dashboard/` | ✅ |
| Acceptance | TP/FN/FP + latency + attribution report | `evaluation/`, `run_netsentry.py evaluate` | ✅ (labelled replays) |
| Offline training | baseline + labels + run-level split | `attack_generator/`, `training/` | ✅ (lab data) |

## Two scoring paths (as designed)

* **With forecast**: `0.40·rule + 0.30·anomaly + 0.30·forecast`.
* **Without forecast**: `(4·rule + 3·anomaly) / 7` — identical to renormalised 0.4/0.3.
* **Model A/B unavailable**: the term is *absent*, not zero. Otherwise a warming-up
  anomaly model would silently push every alert one severity band down.

Each alert records `risk.path` = `full` | `detection-only` | `rule-only` so the scoring
path is auditable per alert.
