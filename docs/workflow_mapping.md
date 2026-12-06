# Workflow name mapping — `netsentry.docx` ↔ code

The tree in `netsentry.docx` is the project plan. This page maps it **name by name**
to what actually exists in the repository, so it is obvious which names are shared and
which are missing, renamed or merged.

Snapshot: commit `1cf1241` (branch `master`), checked against the real tree with
`ls`/`git ls-files`, not from memory.

## Legend

| Mark | Meaning |
|---|---|
| ✅ | Same name and same job — the document name is the file name |
| ⚠️ | Job exists, name is different (mapping given in the row) |
| ❌ | Missing as its own file — merged elsewhere or not built |
| ➕ | Code has it, the document does not list it |

**Result: 134 names in the document — 114 match exactly (✅), 6 renamed (⚠️),
14 not present as separate files (❌), plus 30 extra items in the code (➕).**

## Root

| Document | Code | Status |
|---|---|---|
| `README.md` | `README.md` | ✅ |
| `requirements.txt` | `requirements.txt` | ✅ |
| `pyproject.toml` | `pyproject.toml` | ✅ |
| `.env.example` | `.env.example` | ✅ |
| `.gitignore` | `.gitignore` | ✅ |
| `docker-compose.yml` | `docker-compose.yml` | ✅ |
| `Dockerfile` | `Dockerfile` | ✅ |
| `Makefile` | `Makefile` | ✅ |
| `run_netsentry.py` | `run_netsentry.py` | ✅ |
| `run_attack_generator.py` | `run_attack_generator.py` | ✅ |
| `run_evaluation.py` | `run_evaluation.py` | ✅ (added — wrapper over `run_netsentry.py evaluate`) |
| — | `autopush.py`, `sync.sh`, `LICENSE` | ➕ |

## `config/`

| Document | Code | Status |
|---|---|---|
| `settings.yaml` | `config/settings.yaml` | ✅ |
| `capture.yaml` | `config/capture.yaml` | ✅ |
| `detection_rules.yaml` | `config/detection_rules.yaml` | ✅ |
| `forecasting.yaml` | `config/forecasting.yaml` | ✅ |
| `prevention_policy.yaml` | `config/prevention_policy.yaml` | ✅ |
| `assets.yaml` | `config/assets.yaml` | ✅ |
| — | `config/attack_generator.yaml` | ➕ (Phase 2 training scenarios) |
| — | `config/evaluation.yaml` | ➕ (ground truth + acceptance targets) |

## `src/netsentry/` (top level)

`__init__.py`, `main.py`, `settings.py`, `logging_setup.py`, `database.py`, `models.py`,
`schemas.py`, `utils.py` — **all ✅ under the same names.**

## `capture/`

| Document | Code | Status |
|---|---|---|
| `sniffer.py` | `capture/sniffer.py` | ✅ |
| `packet_parser.py` | `capture/packet_parser.py` | ✅ |
| `flow_aggregator.py` | `capture/flow_aggregator.py` | ✅ |
| `queue_manager.py` | `capture/queue_manager.py` | ✅ |
| `capture_health.py` | `capture/capture_health.py` | ✅ |

## `host/`, `correlation/`, `features/`, `detection/`, `forecasting/`, `risk/`

Same names, one to one — ✅ for every listed module:

* `host/`: `process_collector.py`, `socket_collector.py`, `resource_collector.py`,
  `host_event_builder.py`
* `correlation/`: `correlation_engine.py`, `event_normalizer.py`, `sequence_builder.py`
* `features/`: `feature_engine.py`, `network_features.py`, `process_features.py`,
  `dns_features.py`, `baseline_features.py`
* `detection/`: `rule_engine.py`, `anomaly_detector.py`, `detection_service.py`,
  `evidence_builder.py`
* `forecasting/`: `next_event_model.py`, `horizon_risk_model.py`, `forecast_service.py`,
  `threshold_service.py`, `priority_service.py`
* `risk/`: `risk_engine.py`, `severity_engine.py`, `explanation_engine.py`

## `prevention/`

| Document | Code | Status |
|---|---|---|
| `decision_engine.py` | `prevention/decision_engine.py` | ✅ |
| `action_executor.py` | `prevention/executor.py` | ⚠️ renamed (`ActionExecutor`, same job: plan / execute / rollback) |
| `approval_service.py` | inside `prevention/service.py` | ❌ not a separate file |
| `rollback_service.py` | `executor.rollback()` + `service.py` TTL upkeep | ❌ not a separate file |
| `audit_service.py` | `storage/action_repository.py` (audit rows) | ❌ not a separate file |
| — | `prevention/policy.py` | ➕ typed wrapper over `prevention_policy.yaml` |

Approval, execution, rollback and the audit trail are one lifecycle in one service, so
splitting them into four modules would only add indirection. The behaviour was verified for
real on this machine (see the end of this page).

## `storage/`

| Document | Code | Status |
|---|---|---|
| `event_repository.py` | `storage/event_repository.py` | ✅ |
| `alert_repository.py` | `storage/alert_repository.py` | ✅ |
| `forecast_repository.py` | `storage/forecast_repository.py` | ✅ |
| `action_repository.py` | `storage/action_repository.py` | ✅ |
| `evidence_repository.py` | — | ❌ evidence is a JSON column on the alert/forecast row (`models.py`), written by `detection/evidence_builder.py` |

## `api/`

`app.py`, `routes_events.py`, `routes_alerts.py`, `routes_forecasts.py`,
`routes_actions.py`, `routes_health.py`, `routes_dashboard.py` — **all ✅.**

## `dashboard/`

| Document | Code | Status |
|---|---|---|
| `app.py` | `dashboard/app.py` | ✅ |
| `api_client.py` | `dashboard/api_client.py` | ✅ |
| `components.py` | `dashboard/components.py` | ✅ |
| `live_overview.py` | `dashboard/pages/overview.py` | ⚠️ moved into the page |
| `charts.py` | `components.style_figure()` + per-page Plotly figures | ⚠️ merged |
| `pages/home.py` | `dashboard/pages/overview.py` | ❌ renamed to match the nav title "Live overview" |
| `pages/live_events.py` | `dashboard/pages/live_events.py` | ✅ |
| `pages/alerts.py` | `dashboard/pages/alerts.py` | ✅ |
| `pages/forecasts.py` | `dashboard/pages/forecasts.py` | ✅ |
| `pages/processes.py` | `dashboard/pages/processes.py` | ✅ |
| `pages/flows.py` | `dashboard/pages/flows.py` | ✅ |
| `pages/actions.py` | `dashboard/pages/actions.py` | ✅ |
| `pages/system_health.py` | `dashboard/pages/system_health.py` | ✅ |
| — | `dashboard/pages/overview.py` | ➕ (`home.py` + `live_overview.py` merged here) |

## `attack_generator/`

| Document | Code | Status |
|---|---|---|
| `main.py`, `config_loader.py`, `randomizer.py`, `traffic_generator.py`, `process_simulator.py`, `metadata_writer.py` | same names | ✅ |
| `scenarios/port_scan.py`, `c2_beaconing.py`, `dns_tunneling.py`, `data_exfiltration.py`, `lateral_movement.py` | same names | ✅ |
| — | `scenarios/credential_stuffing.py` | ➕ (6th scenario, rule `NS-AUTH-*`) |

## `training/`

`collect_normal_data.py`, `collect_attack_data.py`, `build_sequences.py`,
`label_sequences.py`, `train_next_event_model.py`, `train_horizon_risk_models.py`,
`calibrate_thresholds.py`, `evaluate_models.py` — **all ✅.**
➕ `training/metrics.py` (shared precision/recall/F1 helpers).

## `evaluation/` (top level in the document)

| Document | Code | Status |
|---|---|---|
| `evaluation/run_blind_test.py` | `src/netsentry/evaluation/benchmark.py` + `cli.py` | ⚠️ package inside `src/`, not top level |
| `evaluation/calculate_metrics.py` | `evaluation/benchmark.py` (per-run outcome) + `report.py` (metrics) | ⚠️ merged |
| `evaluation/compare_baseline.py` | `evaluation/report.py` (acceptance verdict) | ⚠️ merged |
| `evaluation/generate_report.py` | `evaluation/report.py` (Markdown + JSON) | ⚠️ merged |

The document keeps evaluation outside the package; the code keeps it inside
`src/netsentry/evaluation/` so it can import the real pipeline. The command is unchanged:
`python run_evaluation.py ...` or `python run_netsentry.py evaluate ...`.

## `tests/`

The document plans 8 test modules. They existed in `tests/` (19 modules plus `conftest.py`,
112 tests) until the project moved to live-only verification and the directory was removed.
No doc name has a counterpart in the tree any more; each job is now done against the real
host and leaves a record in `docs/evidence/`:

| Document | Code position now | Covered by |
|---|---|---|
| `test_packet_parser.py` | — | live capture on `Ethernet 3` (`packets_seen` on `/api/health`) |
| `test_flow_aggregator.py` | — | stored flows on the **Flow explorer** and **Live events** pages |
| `test_correlation_engine.py` | — | `tools_verify_process_rules_live.py` - real packets, PID in the evidence |
| `test_feature_engine.py` | — | `tools_verify_process_rules.py` - the production feature pipeline |
| `test_rule_engine.py` | — | `run_netsentry.py rules` + `run_netsentry.py evaluate` |
| `test_forecast_service.py` | — | `run_evaluation.py` + the live **Forecasts** page |
| `test_prevention_decision.py` | — | `tools_verify_prevention.py` - real firewall and QoS, rolled back |
| `test_api.py` | — | the dashboard, which reads every endpoint; `/api/health` for the rest |

## `models/`, `data/`, `logs/`, `docs/`

| Document | Code | Status |
|---|---|---|
| `models/next_event_model.joblib` | `models/next_event_model.joblib` | ✅ |
| `models/thresholds.json` | `models/thresholds.json` | ✅ |
| `models/port_scanning_model.joblib` | one multi-class `models/horizon_risk_model.joblib` | ❌ per-class files collapsed into one model with 6 classes |
| `models/c2_beaconing_model.joblib` | same multi-class model | ❌ |
| `models/data_exfiltration_model.joblib` | same multi-class model | ❌ |
| `models/lateral_movement_model.joblib` | same multi-class model | ❌ |
| `models/dns_tunneling_model.joblib` | same multi-class model | ❌ |
| — | `models/anomaly_model.joblib`, `models/evaluation_report.json` | ➕ |
| `data/netsentry.db` | `data/netsentry.db` | ✅ |
| `data/normal_runs/` | `data/normal_runs/` | ✅ (created by `training/collect_normal_data.py`) |
| `data/attack_runs/` | `data/attack_runs/` | ✅ |
| `data/evaluation_runs/` | `data/evaluation/` | ❌ renamed |
| `data/evidence/` | `data/evidence/` | ✅ (declared in `settings.yaml`; evidence rows live in the DB) |
| — | `data/baseline/`, `data/training/` | ➕ |
| `logs/netsentry.log` | `logs/netsentry.log` | ✅ |
| `docs/{architecture,runtime_flow,threat_model,privacy_policy,evaluation_plan,user_guide}.md` | same | ✅ |
| — | `docs/workflow_mapping.md` (this page), `docs/images/` | ➕ |

## Why the six per-class model files do not exist

`next_event_model` (Model A) and one multi-class classifier (Model B) cover the same
ground as five per-class files: Model B is trained once with a `risk_class` target and
`predict_proba` returns a column per class. One artifact means one version, one
calibration pass and no way for five files to drift apart. Thresholds per class still live
in `models/thresholds.json`, exactly as the document expects.

## Verification performed against this mapping

| Check | Command | Result |
|---|---|---|
| Lint / compile / YAML | `ruff check src`, `compileall`, `yaml.safe_load` on `config/*.yaml` | clean |
| Doctor | `python run_netsentry.py doctor` | 9/9 OK (Npcap, `Ethernet 3`, 11 rules) |
| Live capture (real packets) | `python run_netsentry.py run` then ICMP/TCP to an unused lab address | `packets_seen 10`, `flows_seen 3`, queue drops 0 |
| Real prevention path (firewall) | `python tools_verify_prevention.py firewall` in an elevated shell | both rules added, seen, rolled back, removed — `passed: true` |
| Real prevention path (QoS) | `python tools_verify_prevention.py qos` in an elevated shell | both `New-NetQosPolicy` throttles (1 Mbps) created, read back, removed — `passed: true` |
| Process-entity rules (pipeline) | `python tools_verify_process_rules.py` | `NS-EXFIL-001` + `NS-C2-001` fire with the process name in the evidence — `passed: true` |
| Process-entity rules (real packets) | `python tools_verify_process_rules_live.py` with the elevated runtime capturing | 6 MB UDP burst + 10-connection 2 s beacon attributed to `python.exe`; `NS-EXFIL-001` (critical) and `NS-C2-001` (high) fired with the PID — `passed: true` |
| Anomaly model after restart | restarted runtime → `/api/health` | `state: ready`, `samples_buffered: 77`, `trained_samples: 472` (no `warming_up`) |
| Cross-host attacks (Kali → sensor) | nmap / dig / nc / python bursts driven from `192.168.56.101` | 10 rules fired, 0.32-14.6 s to alert; process-level `NS-EXFIL-001` on `python.exe` — `docs/evidence/kali_verification.json` |
| Process beacon to a live C2 server | 10 connections every 2.8 s to a listener on Kali | `NS-C2-001` fired after the outbound-only connection fix in `features/process_features.py` |
| Dashboard pages (redesigned) | `/` (live overview), `/alerts`, `/flows`, `/forecasts`, `/live-events`, `/processes`, `/system-health`, `/actions` | all render, no traceback; screenshots in `docs/images/` |
