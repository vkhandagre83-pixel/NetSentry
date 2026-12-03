# NetSentry architecture

## Process model

One Python process, several daemon threads:

| Thread | Responsibility | File |
|---|---|---|
| `capture` | Scapy `sniff()` loop (or pcap replay), pushes raw packets | `capture/sniffer.py` |
| `processor` | parse → correlate → features → flow aggregation → DB batches | `main.py` |
| `detector` | every `evaluation_interval_seconds`: rules + anomaly + risk → alerts | `detection/detection_service.py` |
| `host` | every 5s: psutil process sample → `host_samples` | `host/process_collector.py` |
| `health` | every 5s: counters + cpu/mem → `health_snapshots` | `main.py` |
| `sockets` | every 2s: rebuild socket table for PID correlation | `host/socket_collector.py` |
| `prevention` | every 30s: active forecasts → proposals, TTL → auto-rollback | `prevention/service.py`, `main.py` |
| `api` | uvicorn serving FastAPI | `api/app.py` |

Shared state between threads is either a lock-protected structure (`CaptureHealth`,
`FeatureEngine`, `SocketTable`) or the bounded queue (`BoundedQueue`).

## Data path

```
sniff() ──► BoundedQueue(20000) ──► PacketParser ──► PacketRecord
                                        │
                     SocketTable.lookup ─┴─► process_pid / process_name
                                        │
             ┌──────────────────────────┴───────────────────────────┐
             ▼                                                      ▼
      FlowAggregator (5-tuple)                            FeatureEngine (rolling deques)
             │                                              source_ip / destination_ip / process
             ▼                                                      │
      flows table (SQLite)                                          ▼
                                                    rule_engine + anomaly_detector (1s tick)
                                                            │
                                                            ▼
                                             RiskEngine → SeverityEngine → evidence
                                                            │
                                                            ▼
                                                   alerts table + REST API
```

## Why the queue

`sniff()` runs inside Scapy's own loop. Anything slow in the callback drops packets, so
the callback only enqueues. Parsing, correlation and SQLite writes all happen on the
processor thread. If the queue fills, packets are **counted** as dropped instead of
growing memory without bound (`capture/queue_manager.py`, surfaced as
`queue_dropped` in the health API).

## Why features are separate from flows

Flows are stored after they close (idle timeout), which is too late for real-time
detection of a 2-second port scan. The feature engine therefore consumes **per-packet**
observations and keeps a short rolling window per entity, so a rule with
`window_seconds: 10` can fire while the scan is still running.

## Storage

SQLite with WAL, `synchronous=NORMAL`, `busy_timeout=30000`. Single writer thread for
flows/host samples plus the API's read sessions and the detector's alert writes.
Every session is short-lived (`session_scope()`), so readers never block the writer for
long.

Tables: `flows`, `alerts`, `host_samples`, `health_snapshots`, `forecasts`, `actions`.
`actions` prevention ka audit trail hai (plan, inverse commands, output, decision
rationale, TTL, approver) — isi se rollback replay ho sakta hai.

## Extension points

* **New detection** → add a rule to `config/detection_rules.yaml` (no code change) if the
  feature already exists; otherwise add it in `features/network_features.py` and list it
  in `NUMERIC_FEATURE_KEYS` for the anomaly vector.
* **Phase 2 forecasting** → `forecasting/` package + `storage/forecast_repository.py`,
  wired into `DetectionService` by passing `forecast_score` to `RiskEngine.compute`.
* **Phase 3 prevention** → `prevention/` package: `policy.py` (mode/threshold/allowlist),
  `decision_engine.py` (pure decision, testable), `executor.py` (platform plan + inverse),
  `service.py` (approval state machine + audit). Naya action add karna ho to policy config
  mein entry + executor mein `plan()` case + `reversible` flag chahiye.
* **Phase 4 evaluation** → `evaluation/` package: `expectations.py` (ground truth from
  `config/evaluation.yaml`), `benchmark.py` (labelled pcap ko asli pipeline se replay karke
  per-run outcome), `report.py` (metrics + PASS/FAIL + Markdown). Naya scenario add karna ho
  to `attack_generator` scenario + `config/evaluation.yaml` mein expected rules entry
  chahiye - detection code chhuna nahi padta.
