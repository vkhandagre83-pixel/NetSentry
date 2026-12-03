# NetSentry

[![ci](https://github.com/vkhandagre83-pixel/NetSentry/actions/workflows/ci.yml/badge.svg)](https://github.com/vkhandagre83-pixel/NetSentry/actions/workflows/ci.yml)
[![Python 3.11 | 3.13](https://img.shields.io/badge/python-3.11%20%7C%203.13-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Prevention: monitor-only (default)](https://img.shields.io/badge/prevention-monitor--only%20(default)-2f6f4f)](config/prevention_policy.yaml)

Local, single-host network security lab: **real packet capture → process correlation →
detection → alerts → API → dashboard**, plus forecasting and audited prevention.

Designed so that a real attacker VM (Kali) on the same lab network can be used to
validate every detection with real traffic, not mocks.

> **Current status: Phase 1 verified, Phase 2 (forecasting) trained, Phase 3 (prevention)
> built, Phase 4 (acceptance evaluation) shipped.** Prevention default `monitor-only` +
> `dry_run: true` hai: approve karne par bhi sirf plan record hota hai, system par kuch
> nahi lagta. Real blocking ke liye mode aur dry_run dono kholne padte hain (section 2b).
> `run_netsentry.py evaluate` labelled pcaps ko asli pipeline se replay karke TP/FN/FP,
> latency aur attribution ke saath PASS/FAIL report deta hai (section 2d).

---

## Dashboard

Screenshots ek asli local run se hain: `soft-prevention` mode, `dry_run: true`, aur DB mein
lab attack pcaps ka replay. Dashboard API-only mode mein chal raha tha, isliye overview
par **Packets captured 0** dikhta hai (capture process nahi chal raha tha); flows aur
alerts replay se aaye hain. Frames mein sirf lab IPs (`192.168.56.x`) aur documentation
IPs (`203.0.113.x`) hain - koi API token, hostname ya payload nahi.

| Live overview | Alerts |
|---|---|
| [![Live overview: flows, severity split, top talkers and triggered rules](docs/images/overview.png)](docs/images/overview.png) | [![Alerts: expanded high-severity alert with risk breakdown and evidence](docs/images/alerts.png)](docs/images/alerts.png) |

[![Response actions: pending approval, dry-run history, reversibility map and per-class thresholds](docs/images/actions.png)](docs/images/actions.png)

---

## 1. What actually works right now

| Capability | Status | Where |
|---|---|---|
| Live capture (Scapy + Npcap), BPF filter | ✅ verified | `src/netsentry/capture/sniffer.py` |
| Packet parsing: IP/TCP/UDP/ICMP, DNS qname, HTTP Host, TLS SNI | ✅ verified | `capture/packet_parser.py` |
| Bidirectional flow aggregation, bytes in/out, idle expiry | ✅ verified | `capture/flow_aggregator.py` |
| Packet → process correlation via socket table | ✅ partial (non-admin limits) | `correlation/correlation_engine.py` |
| Rolling feature engine (scan, DNS, beacon, volume features) | ✅ verified | `features/` |
| YAML rule engine with cooldowns + scoring | ✅ verified | `detection/rule_engine.py` |
| Self-calibrating Isolation Forest anomaly scoring | ✅ verified | `detection/anomaly_detector.py` |
| Risk fusion + severity bands + explainable evidence | ✅ verified | `risk/`, `detection/evidence_builder.py` |
| SQLite persistence (flows, alerts, host samples, health) | ✅ verified | `storage/`, `database.py` |
| REST API (FastAPI) | ✅ verified | `api/` |
| Dashboard (Streamlit, 8 pages) | ✅ pages verified in a real browser | `dashboard/` |
| pcap replay | ✅ verified | `run_netsentry.py replay` |
| Labelled attack generator (pcap + ground truth) | ✅ verified | `attack_generator/` |
| Dataset builder from real feature pipeline | ✅ verified | `training/build_sequences.py` |
| Model A next-event / Model B horizon risk | ✅ trained | `training/train_*.py` → `models/*.joblib` |
| Threshold calibration + priority ranking | ✅ verified | `training/calibrate_thresholds.py`, `forecasting/` |
| Forecast served live + risk fusion (forecast term) | ✅ verified | `forecasting/forecast_service.py` |
| Prevention: decision engine, approval queue, executor, rollback, audit | ✅ built (dry-run default) | `prevention/`, `storage/action_repository.py` |
| Acceptance evaluation: TP/FN/FP, latency, attribution, PASS/FAIL report | ✅ measured on labelled replays | `evaluation/`, `run_netsentry.py evaluate` |

---

## 2. Quick start (Windows, this machine)

```bash
# 1. environment
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt
.venv/Scripts/python -m pip install -e ".[dev]"   # dev extras: pytest + ruff

# 2. verify capture is possible (Npcap, interface, permissions)
.venv/Scripts/python run_netsentry.py doctor

# 3. see which adapters are available
.venv/Scripts/python run_netsentry.py interfaces

# 4. run: capture + detection + API
.venv/Scripts/python run_netsentry.py run
```

Then in a **second terminal**:

```bash
.venv/Scripts/python -m streamlit run src/netsentry/dashboard/app.py
```

* API + interactive docs → <http://127.0.0.1:8000/docs>
* Dashboard → <http://localhost:8501> (Streamlit prints the exact URL)

Other commands:

```bash
.venv/Scripts/python run_netsentry.py rules              # loaded rules
.venv/Scripts/python run_netsentry.py init-db            # schema only
.venv/Scripts/python run_netsentry.py api                # API only (DB read)
.venv/Scripts/python run_netsentry.py replay --pcap data/attack_runs/kali_sim_scan.pcap
.venv/Scripts/python autopush.py                         # har change par auto commit + push
.venv/Scripts/python -m pytest                           # 98 tests
.venv/Scripts/python -m ruff check src tests             # lint (dev extras)
```

Replay purane pcap ke timestamps ko **ab par shift** karta hai (`capture.yaml → replay.retime: true`),
warna 10s/30s/60s detection windows khaali rehti hain aur koi alert nahi aata.
Relative spacing same rehti hai, isliye beacon interval jaise features bhi sahi nikalte hain.

---

## 2b. Prevention: approval queue, execution, rollback (Phase 3)

Prevention default **off** hai — `config/prevention_policy.yaml` ka `mode` aur `dry_run`
gate karte hain:

```bash
# monitor-only (default): sirf detect + alert
.venv/Scripts/python run_netsentry.py run

# soft-prevention: reversible actions (rate limit, DNS block, process suspend)
NETSENTRY_MODE=soft-prevention .venv/Scripts/python run_netsentry.py run

# hard-containment: disruptive actions (firewall block, terminate) - approval ke baad
NETSENTRY_MODE=hard-containment .venv/Scripts/python run_netsentry.py run
```

Flow: forecast tick (ya dashboard ka manual form) → **proposal** (`pending_approval`) →
approve/reject → execute/simulate → TTL par auto-rollback ya manual rollback. Har row
`actions` table mein plan, inverse commands, command output aur decision rationale ke saath
rehta hai, isliye audit trail complete hai. `dry_run: true` (default) par approve karne
par sirf **planned** commands save hote hain.

Approve/reject/rollback **atomic** hain: har transition ek DB compare-and-swap
(`UPDATE ... WHERE state IN (...)`) hai aur execution se *pehle* claim hota hai
(`executing`, `rolling_back`). Double click, retry ya do parallel requests mein sirf ek
jeetti hai, dusri `409 invalid_state` paati hai - same action do baar execute nahi hota.

Claim ke baad process crash ho jaye to row `executing` / `rolling_back` mein atak jati hai.
Iske liye timeout recovery hai: `defaults.stale_claim_seconds` (default 180s) se purana
claim `failed` (executing) ya `rollback_failed` (rolling_back) par resolve hota hai, aur
`result.stale_recovery` mein previous state + claim time note rehta hai. Recovery success
assume nahi karta - action laga ya nahi, yeh operator ko manually verify karna hota hai.
Recovery prevention loop ke har tick (30s) par aur approve/reject/rollback request par bhi
chalti hai, isliye API-only mode mein bhi row atki nahi rehti.

| action | Windows | Undo |
|---|---|---|
| `rate_limit` | PowerShell `New-NetQosPolicy` (1 Mbps throttle) | `Remove-NetQosPolicy` |
| `dns_block` | `netsh advfirewall` port 53 block | `netsh ... delete rule` |
| `firewall_block_ip` | `netsh advfirewall` in+out block | `netsh ... delete rule` |
| `process_suspend` | psutil suspend | psutil resume |
| `process_terminate` | psutil terminate | ❌ irreversible (rollback refuse) |

Linux par `iptables` (block + hashlimit) use hota hai. `host_isolate` jaan-bujh kar script
nahi hota: galat profile par sensor khud lock out ho sakta hai. Config isi sach ko dikhata
hai - `actions.host_isolate` par `executor: manual` aur `reversible: false` set hai, isliye
dashboard policy table mein woh manual dikhta hai, approve karne par state `unsupported`
aata hai aur operator manual runbook follow karta hai.

Safety rails: loopback / multicast / sensor ke apne IP aur allowlisted processes
(`lsass.exe`, `services.exe`, …) par koi action nahi lagta; hourly cap
(`max_actions_per_hour`) aur duplicate cooldown enforced hai; har action approval ke bina
nahi chalta.

## 2c. Train the forecasting models (Phase 2)

Forecasting needs labelled data. The generator creates realistic lab captures **offline**
(no packets on the wire) with ground-truth timelines:

```bash
# 1. generate labelled pcaps (12 variants per scenario)
.venv/Scripts/python run_attack_generator.py generate

# 2. build the training dataset through the real feature pipeline
.venv/Scripts/python -m training.build_sequences

# 3. train both models (run-level, scenario-stratified split)
.venv/Scripts/python -m training.train_horizon_risk_models
.venv/Scripts/python -m training.train_next_event_model

# 4. calibrate probability cutoffs -> models/thresholds.json (auto-loaded by the service)
.venv/Scripts/python -m training.calibrate_thresholds

# 5. holdout metrics on unseen runs
.venv/Scripts/python -m training.evaluate_models
```

After training, `run` starts a forecast thread (every 20 s) and the **Forecasts** page
shows primary risk, active list and watchlist. Alerts whose rule tags map to an active
forecast get the forecast term in the risk formula
(`0.40·rule + 0.30·anomaly + 0.30·forecast`), otherwise the documented detection-only
path is used.

> `privilege_escalation` has no scenario yet, so it stays untrained and is reported as
> `skipped` instead of being faked.

### Measured results (generated lab traffic — 84 runs, 11,508 windows)

Split by **run**, scenario-stratified: 56 train / 14 validation / 14 holdout runs
(1,834 holdout windows). Ye numbers `models/evaluation_report.json` se hain.

| Model | Holdout metric |
|---|---|
| Model A next event | top-1 **0.958**, top-3 **1.000** (5 coarse classes: dns_query, tcp_syn, tcp_ack, tcp_data, udp_datagram) |
| Model B `port_scanning` (cut 0.60) | P 1.000 · R 1.000 · F1 1.000 · FPR 0.000 |
| Model B `c2_beaconing` (cut 0.70) | P 1.000 · R 0.996 · F1 0.998 · FPR 0.000 |
| Model B `dns_tunneling` (cut 0.70) | P 1.000 · R 1.000 · F1 1.000 · FPR 0.000 |
| Model B `lateral_movement` (cut 0.70) | P 1.000 · R 1.000 · F1 1.000 · FPR 0.000 |
| Model B `credential_stuffing` (cut 0.70) | P 1.000 · R 1.000 · F1 1.000 · FPR 0.000 |
| Model B `data_exfiltration` (cut 0.75) | P 1.000 · R 1.000 · F1 1.000 · FPR 0.000 |

> **Honest caveat:** ye numbers *generated* traffic par hain, real Kali par nahi. Ye sirf
> proof hai ki pipeline seekhta hai aur serve karta hai — real detection proof nahi.
> Kali se attack chala kar `evaluate_models` dobara chalayein aur dono numbers alag
> report karein.
>
> `models/thresholds.json` ke calibrated cutoffs **kabhi configured `min_probability`
> se neeche nahi jaate** (design floor), warna lab separability ki wajah se real traffic
> par alerts flood ho jaate.
>
> Scenario generators me intensity jitter hai (ports/pps/size ±). Bina jitter ke model
> sirf ek exact intensity yaad kar leta tha aur naye scan par confidence girti thi
> (0.62 vs 0.39 observed).
>
> Seeds `run_seed()` (crc32-based) se aate hain, isliye dataset build aur evaluation
> reproducible hain — pehle `hash()` use hota tha jo har process me badal jaata tha.

## 2d. Acceptance evaluation (Phase 4)

`evaluate` labelled pcaps ko **asli pipeline** se replay karta hai (parse → correlation →
features → YAML rules + Isolation Forest → risk), alerts ek fresh temp SQLite DB mein
likhta hai, aur phir `config/evaluation.yaml` ke ground truth se TP/FN/FP, latency aur
entity attribution nikaal kar acceptance verdict deta hai:

```bash
# labelled runs (data/attack_runs/*.meta.json), ek variant per scenario
.venv/Scripts/python run_netsentry.py evaluate --limit 1 --out data/evaluation/acceptance_report.md

# original rate par replay (window-based volume rules ke liye faithful, slow)
.venv/Scripts/python run_netsentry.py evaluate --scenario normal --limit 1 --speed 1.0

# apna Kali capture evaluate karo
.venv/Scripts/python run_netsentry.py evaluate --pcap data/kali_scan.pcap --label port_scan
```

`--out` Markdown report likhta hai aur uske saath `.json` (same numbers, machine-readable).
Exit code `0` = saare acceptance checks pass, `1` = fail. Checks `config/evaluation.yaml`
se aate hain (TP rate, benign high alerts, benign low/medium budget, median latency,
entity accuracy).

Measured on this machine (7 runs, `--limit 1`, as-fast replay):

| Scenario | Outcome | Fired | Latency |
|---|---|---|---|
| `port_scan` | TP | `NS-RECON-001` | 1.03s |
| `credential_stuffing` | TP | `NS-RECON-004` (+ anomaly) | 1.02s |
| `dns_tunneling` | TP | `NS-DNS-001`, `NS-DNS-002` | 1.00s |
| `data_exfiltration` | TP (partial) | `NS-EXFIL-002` (process rule admin ke bina nahi) | 1.02s |
| `lateral_movement` | TP | `NS-LATERAL-001` | 1.01s |
| `c2_beaconing` | skipped | replay mein PID attribution nahi | — |
| `normal` | 1 low/medium alert | `NS-DNS-002` (fast-replay compression) | 1.02s |

Verdict: **PASS** - tp_rate 1.00 (5/5 scored), benign critical/high 0, benign
low/medium 1 (budget 2), median latency 1.02s, entity accuracy 1.00.

> **Honest caveats:** ye numbers *generated* lab traffic par hain, real Kali par nahi.
> `latency` = replay start se pehla alert persist hone tak ka pipeline delay; live attack
> ke T0 se detect hone ka wall-clock time isse zyada hoga. Fast replay (`--speed 0`) wall
> clock compress karta hai - isi wajah se benign run par `NS-DNS-002` fire hua; `--speed 1.0`
> par woh nahi aata (sirf ek low `NS-ANOM-001`). Process-entity rules (`NS-C2-001`,
> `NS-EXFIL-001`) replay mein `skipped` hain, kyunki socket→PID attribution chahiye.

## 2e. Auto-push on every change (optional)

```bash
.venv/Scripts/python autopush.py           # foreground watcher (Ctrl+C se band)
make watch                                 # same command
.venv/Scripts/python autopush.py --once    # bas ek baar sync karke exit
bash sync.sh "fix: message"                # manual one-shot commit + push
```

Watcher `git status --porcelain` ko 2s par poll karta hai, change milne par 2.5s
debounce ke baad `git add -A` → commit → `git push origin <branch>` chalata hai.
`.gitignore` respect hota hai, isliye `.env`, `data/`, `logs/`, `*.db`, `*.pcap`
kabhi push nahi hote.

Push fail hone par commit **local** reh jaata hai (kaam lost nahi hota), terminal me
`PUSH FAIL hua` block mein git ki asli error aur uska fix aata hai (remote par naye
commits → `git pull --rebase`; auth → `gh auth login`; network → retry), aur watcher
har 30s me apne aap dobara try karta hai. Tuning: `--interval`, `--debounce`,
`--retry`, `--message`.

## 3. Wiring up Kali (real attack testing)

This machine currently has:

* **`Ethernet 3` = VirtualBox Host-Only adapter = `192.168.56.1`** ← sensor interface
* `WiFi` = `10.91.48.81` (uplink, not the lab)

NetSentry already auto-selects `192.168.56.1` because of `ip_hint` in
`config/capture.yaml`. So:

1. Kali VM → Settings → Network → Adapter 1 → **Host-only Adapter** (same one).
2. In Kali: `ip a` → should get something like `192.168.56.10x`.
3. Verify reachability from Kali:

   ```bash
   ping -c 3 192.168.56.1
   ```

4. Start NetSentry, then confirm in the dashboard **Live events** page that your pings
   appear (protocol ICMP) and on **System health** that `packets_seen` is rising.

### Attack → rule mapping (what to run and what must fire)

| # | Kali command | Expected alert | Rule |
|---|---|---|---|
| 1 | `nmap -sS -p 1-200 192.168.56.1` | TCP SYN port scan, HIGH | `NS-RECON-001` |
| 2 | `nmap -sU --top-ports 40 192.168.56.1` | UDP port scan, MEDIUM | `NS-RECON-002` |
| 3 | `nmap -sn 192.168.56.0/24` | ICMP host discovery sweep, MEDIUM | `NS-RECON-003` |
| 4 | `hydra -l root -P /usr/share/wordlists/rockyou.txt ssh://192.168.56.1` | Brute force, HIGH | `NS-RECON-004` |
| 5 | `for i in $(seq 1 60); do dig +short $(head -c 60 /dev/urandom \| base64 \| tr -d '=+/' \| head -c 50).tunnel.lab @192.168.56.1; done` | DNS tunnelling, HIGH | `NS-DNS-001` |
| 6 | `dd if=/dev/zero bs=1M count=8 \| nc 192.168.56.1 4444` (listener on host) | Data exfiltration, CRITICAL | `NS-EXFIL-001` |
| 7 | `crackmapexec smb 192.168.56.0/24` | Lateral movement, HIGH | `NS-LATERAL-001` |
| 8 | `hping3 --flood -p 80 192.168.56.1` (short bursts only) | Volumetric flood, HIGH | `NS-DOS-001` |
| 9 | `while true; do curl -s -m 2 http://192.168.56.1:8080/ping >/dev/null; sleep 5; done` | C2 beaconing, HIGH | `NS-C2-001` |

Rules 6 and 9 are **process-entity** rules: they need socket→PID correlation, which
needs NetSentry to run **as Administrator** on Windows for full socket visibility.
Rules 1–5, 7, 8 are **IP-entity** rules and work without admin.

Timing notes:

* A rule needs its `min_events` inside the configured window (see `config/detection_rules.yaml`).
* Same rule + same entity fires at most once per `cooldown_seconds` (45–120s).
* The Isolation Forest needs `min_samples: 300` feature vectors before it scores
  (roughly 2–5 minutes of normal traffic). Until then the risk score is
  **rule-only** — that is intentional, so a warming-up model cannot downgrade alerts.

---

## 4. How detection works

```
packet ──► parse (metadata only) ──► socket table lookup ──► feature engine
                                                              │
                    every 1s ──► YAML rules (windowed) ───────┤
                                 └► Isolation Forest ─────────┤
                                                              ▼
                            risk = rules/anomaly (+forecast later)
                                                              ▼
                                   severity band ──► alert + evidence ──► SQLite
```

* **Features** are computed per entity: `source_ip`, `destination_ip`, `process`.
* **Rule score** = severity base (low 30 / medium 50 / high 70 / critical 92) +
  margin bonus (up to 12) for how far thresholds were exceeded.
* **Risk** = `0.40·rule + 0.30·anomaly + 0.30·forecast`, normalised over whichever
  inputs are actually available. With no forecast this reproduces the documented
  detection-only formula `(4·rule + 3·anomaly) / 7`.
* **Severity** = Low `[0,40)`, Medium `[40,70)`, High `[70,90)`, Critical `[90,100]`.
* Every alert stores **evidence**: which conditions were met, observed vs threshold
  values, top ports/destinations, DNS name samples, risk breakdown. No payload.

---

## 5. Configuration

| File | Purpose |
|---|---|
| `config/settings.yaml` | mode, paths, intervals, risk weights, severity bands, privacy |
| `config/capture.yaml` | interface (`auto` + `ip_hint`), BPF filter, flow timeouts, replay speed |
| `config/detection_rules.yaml` | 10 detection rules (window, conditions, cooldown) |
| `config/assets.yaml` | asset sensitivity profiles (used by Phase 2 thresholds) |
| `config/forecasting.yaml` | Model A/B settings + per-class thresholds (Phase 2) |
| `config/prevention_policy.yaml` | soft/hard thresholds, reversibility, allowlist (Phase 3) |
| `config/evaluation.yaml` | acceptance ground truth: scenario→expected rules, targets (Phase 4) |

Environment overrides: `NETSENTRY_MODE`, `NETSENTRY_INTERFACE`, `NETSENTRY_IP_HINT`,
`NETSENTRY_API_HOST`, `NETSENTRY_API_PORT`, `NETSENTRY_DB`, `NETSENTRY_LOG_LEVEL`,
`NETSENTRY_API_TOKEN`. `.env.example` → `.env` copy karo to values seedha load hoti hain
(asli shell env variables ki priority upar rehti hai).

**API token (optional, loopback ke bahar use karne se pehle).** `NETSENTRY_API_TOKEN` set
karne par har `/api/*` call `Authorization: Bearer <token>` maangti hai (sirf `/api/health`
public rehta hai, docker healthcheck ke liye); dashboard bhi wahi env var padhkar token
bhejta hai, isliye **dono processes me same value** set karo:

```bash
# token ko .env mein rakho (gitignored), shell history mein inline mat likho
echo "NETSENTRY_API_TOKEN=$(python -c "import secrets; print(secrets.token_urlsafe(24))")" >> .env
.venv/Scripts/python run_netsentry.py run            # API token ke saath
.venv/Scripts/python -m streamlit run src/netsentry/dashboard/app.py
```

---

## 6. UI ↔ API reference

| Page | Endpoint |
|---|---|
| Home / live overview | `GET /api/dashboard/overview` |
| Live events | `GET /api/events/flows` |
| Flow explorer | `GET /api/events/stats`, `/timeseries`, `/top-talkers` |
| Alerts | `GET /api/alerts`, `POST /api/alerts/{id}/ack` |
| Processes | `GET /api/host/processes` |
| System health | `GET /api/health`, `GET /api/system` |
| Forecasts (Phase 2) | `GET /api/forecasts` |
| Actions (Phase 3) | `GET /api/actions`, `/api/actions/policy`, `GET /api/actions/{id}`, `POST /api/actions/propose`, `POST /api/actions/{id}/approve`, `/reject`, `/rollback` |

Dashboard page URLs (explicit `url_path`, direct bookmark chalega): `/overview`,
`/alerts`, `/flows`, `/forecasts`, `/live-events`, `/processes`, `/system-health`,
`/actions`.

---

## 7. Honest limitations

1. **Admin rights.** Capture works without admin (verified), but full
   `psutil.net_connections()` visibility — needed for reliable process attribution and
   later firewall actions — needs an elevated terminal.
2. **No payload storage, by design.** `snaplen: 128`, bodies dropped, cookies and
   `Authorization` headers never parsed. HTTPS is never decrypted. This means
   content-based detection is out of scope.
3. **Process rules need admin** (see above), so `NS-EXFIL-001` and `NS-C2-001` may stay
   quiet unless NetSentry runs elevated.
4. **Anomaly model needs warm-up** (300 vectors). Until ready, alerts are rule-driven
   and the API/dashboard shows `state: warming_up`.
5. **Docker on Windows cannot capture** the host's traffic. Use native run on Windows;
   `docker-compose.yml` targets a Linux host with `network_mode: host`.
6. **Prevention is opt-in and dry-run by default.** `monitor-only` mode records nothing;
   `soft-prevention`/`hard-containment` sirf proposals banate hain, aur har action ko
   approval chahiye. `dry_run: true` par approve karne ke baad bhi sirf planned commands
   save hote hain. Plan → execute → inverse ka flow fake runner par tests se verified hai
   (`tests/test_prevention.py`), lekin real firewall/QoS change ke liye elevated terminal +
   `dry_run: false` chahiye — yeh path is machine par verify nahi hua (section 2b).
7. **Windows vs Linux actions.** Windows par `netsh advfirewall` (block) aur PowerShell
   `New-NetQosPolicy` (rate limit) use hote hain; Linux par `iptables`. `process_terminate`
   reversible nahi hai, isliye rollback refuse karta hai. `host_isolate` jaan-bujh kar
   script nahi hota — config mein `executor: manual`, executor `unsupported` return karta
   hai (sensor lock-out risk).
8. **Prevention numbers lab forecasts par depend karte hain.** Decision engine forecast
   probability + independent signals par trigger hota hai, aur woh numbers generated lab
   traffic se hain — real Kali validation abhi pending hai.
9. **Auth optional hai, default off.** `NETSENTRY_API_TOKEN` set karo to bearer token
   enforce hota hai (health/docs public); token ke bina API/dashboard ko lab network se
   bahar expose mat karo. Per-user accounts / roles abhi nahi hain — ek hi shared token hai.
10. **Single-run replay anomaly behaviour.** Isolation Forest har run par apne hi traffic se
    warm hota hai, isliye ek 150s benign replay ke tail par low `NS-ANOM-001` aa sakta hai.
    30–60 min baseline par yeh expect nahi hota; isliye acceptance targets low/medium ke liye
    `<= 2` hain, `0` nahi (`config/evaluation.yaml`).

---

## 8. Layout (what exists now)

```
netsentry/
├── .github/workflows/      # CI: ruff + pytest (ubuntu, py 3.11 + 3.13)
├── config/                 # 8 YAML files (evaluation.yaml = Phase 4 ground truth)
├── attack_generator/       # lab scenarios + pcap/metadata writer
├── training/               # dataset build, Model A/B training, calibration, evaluation
├── src/netsentry/
│   ├── main.py             # runtime + CLI (run/api/replay/evaluate/doctor/rules/init-db/interfaces)
│   ├── settings.py database.py models.py schemas.py utils.py logging_setup.py
│   ├── capture/            # sniffer, packet_parser, flow_aggregator, queue_manager, capture_health
│   ├── host/               # process_collector, socket_collector, resource_collector, host_event_builder
│   ├── correlation/        # correlation_engine, event_normalizer, sequence_builder
│   ├── features/           # feature_engine, network/process/dns/baseline features
│   ├── detection/          # rule_engine, anomaly_detector, detection_service, evidence_builder
│   ├── risk/               # risk_engine, severity_engine, explanation_engine
│   ├── storage/            # event, alert, forecast, action repositories
│   ├── forecasting/        # horizon_risk_model, next_event_model, forecast/priority/threshold services
│   ├── prevention/         # policy, decision_engine, executor, service (approval queue)
│   ├── evaluation/         # acceptance benchmark, expectations, markdown report (Phase 4)
│   ├── api/                # app + 6 route modules
│   └── dashboard/          # app (st.navigation router) + components + api_client + 8 views
├── tests/                  # 98 tests
└── docs/                   # architecture, runtime_flow, threat_model, privacy, evaluation, user_guide
```

Phase 2 me aa chuke hain: `forecasting/`, `attack_generator/`, `training/`,
`storage/forecast_repository.py`, `run_attack_generator.py`, `models/*.joblib`
(`models/anomaly_model.joblib` runtime par banta hai). Joblibs aur `data/` gitignored
hain — fresh clone par pehle training chalani padegi (section 2c).

Abhi nahi bana: `storage/evidence_repository.py`. Model-level evaluation abhi bhi
`training/evaluate_models.py` + `models/evaluation_report.json` se hoti hai; detection
acceptance `run_netsentry.py evaluate` se (section 2d).

---

## 9. Safety

Default mode `monitor-only` hai: capture + detection, koi action nahi. Prevention
(`soft-prevention` / `hard-containment`) sirf tab chalta hai jab tum mode kholo, aur har
action approval + policy gating ke baad hi, `dry_run: true` (default) par sirf plan record
hota hai. `host_isolate` jaan-bujh kar manual hai. API aur dashboard par authentication
nahi hai - dono loopback (`127.0.0.1`) par chalte hain, unhe public interface par expose
mat karo. Use it only on networks you own or have written permission to test.
