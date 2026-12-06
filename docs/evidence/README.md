# Verification evidence (sanitized copies)

`logs/` is gitignored — it holds the raw output of every verification run on the lab host and
is never pushed. The files here are **copies of those real runs**, so the claims in
`README.md` can be checked on a fresh clone without exposing a host's runtime directory.

| File | Produced by | Verdict |
|---|---|---|
| `prevention_verify.json` | `python tools_verify_prevention.py` (elevated shell) | `passed: true` — two scoped firewall rules + two `New-NetQosPolicy` 1 Mbps throttles created, read back, rolled back, confirmed gone |
| `process_rules_live.json` | `python tools_verify_process_rules_live.py` (elevated runtime capturing) | `passed: true` — 6 MB UDP burst and a 10-connection/2 s beacon captured as real packets, attributed to `python.exe`; `NS-EXFIL-001` (critical 96.64) and `NS-C2-001` (high 80.63) fired |
| `process_rules_verify.json` | `python tools_verify_process_rules.py` | `passed: true` — the same two rules driven through the production `FeatureEngine → RuleEngine → DetectionService → RiskEngine` objects |
| `kali_verification.json` | the attacks in `README.md` §3 run from the Kali VM against this host | 10 rules fired with per-attack latency; also records the `NS-C2-001` bug this run exposed (`features/process_features.py`) |

## What was changed in the copies

Nothing that carries a result. Only noise and size:

- `prevention_verify.json` — each command's `stdout`/`stderr` is cut to its first non-empty
  line (`Ok.`, `ThrottleRate : 1 MBits/sec`, `Deleted 1 rule(s).`). Commands, return codes,
  `checks` and every `passed` flag are unchanged.
- `process_rules_live.json` — the 25 per-flow rows are replaced by `flow_summary` plus three
  representative rows (one attributed exfil flow, one unattributed flow, one beacon leg).
  `checks`, `alerts` and `passed` are unchanged.
- `process_rules_verify.json` — the dumped copy of `detection_rules.yaml` inside
  `rules_file` is dropped (the same rules are in `config/detection_rules.yaml`).

Every `_note` field in the JSON files says the same thing, so a reader who opens one file
alone still knows it is a trimmed copy.

## Reproducing them

```bash
# needs an elevated terminal (firewall / QoS / full socket table)
.venv/Scripts/python run_netsentry.py run
.venv/Scripts/python tools_verify_process_rules_live.py
.venv/Scripts/python tools_verify_prevention.py
.venv/Scripts/python tools_verify_process_rules.py
```

Each tool rewrites its file under `logs/`; re-run the export to refresh these copies.
