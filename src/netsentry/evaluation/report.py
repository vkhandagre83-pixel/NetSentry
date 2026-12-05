"""Acceptance metrics + evidence report (Phase 4).

Input: per-run outcomes (`benchmark.RunResult`). Output: aggregate metrics, a
PASS/FAIL verdict against the targets, a JSON payload and a Markdown report that
can be pasted straight into a report/documentation.
"""

from __future__ import annotations

import platform
import statistics
from typing import Any, Iterable

from ..utils import iso_from_ts, now_ts
from .benchmark import RunResult
from .expectations import EvaluationConfig


def _fmt(value: float | None, digits: int = 2) -> str:
    return "n/a" if value is None else f"{value:.{digits}f}"


def _name(path: str) -> str:
    """Show just the filename in the report, not the full path."""
    return str(path).replace("\\", "/").rsplit("/", 1)[-1]


def summarise(
    results: Iterable[RunResult], config: EvaluationConfig, replay_speed: float = 0.0
) -> dict[str, Any]:
    """Turn the runs into metrics + an acceptance verdict."""
    runs = list(results)
    tp = [run for run in runs if run.outcome == "tp"]
    fn = [run for run in runs if run.outcome == "fn"]
    clean = [run for run in runs if run.outcome == "clean"]
    false_positive = [run for run in runs if run.outcome == "false_positive"]
    skipped = [run for run in runs if run.outcome == "skipped"]
    errors = [run for run in runs if run.outcome == "error"]

    scored = tp + fn
    tp_rate = (len(tp) / len(scored)) if scored else None

    latencies = sorted(
        run.latency_seconds for run in tp if run.latency_seconds is not None
    )
    median_latency = round(statistics.median(latencies), 2) if latencies else None

    attribution = [run.entity_ok for run in tp if run.entity_ok is not None]
    entity_accuracy = (
        round(sum(1 for ok in attribution if ok) / len(attribution), 2)
        if attribution
        else None
    )

    min_tp_rate = config.target("min_tp_rate")
    max_high_fp = int(config.target("max_benign_high_alerts"))
    max_low_medium_fp = int(config.target("max_benign_low_medium_alerts"))
    max_latency = config.target("max_median_latency_seconds")
    min_entity = config.target("min_entity_accuracy")

    benign_runs = clean + false_positive
    high_fp_runs = [
        run
        for run in false_positive
        if any(str(alert.get("severity") or "") in {"critical", "high"} for alert in run.alerts)
    ]
    low_medium_fp = sum(
        1
        for run in false_positive
        for alert in run.alerts
        if str(alert.get("severity") or "") not in {"critical", "high"}
    )

    checks: list[dict[str, Any]] = [
        {
            "metric": "tp_rate",
            "detail": f"{len(tp)}/{len(scored)} attack runs detected",
            "target": f">= {min_tp_rate:.2f}",
            "observed": None if tp_rate is None else round(tp_rate, 2),
            "ok": tp_rate is not None and tp_rate >= min_tp_rate,
        },
        {
            "metric": "benign_high_alerts",
            "detail": f"{len(high_fp_runs)}/{len(benign_runs)} benign runs raised a critical/high alert",
            "target": f"<= {max_high_fp}",
            "observed": len(high_fp_runs),
            "ok": len(high_fp_runs) <= max_high_fp,
        },
        {
            "metric": "benign_low_medium_alerts",
            "detail": f"{low_medium_fp} low/medium alert(s) across {len(benign_runs)} benign runs",
            "target": f"<= {max_low_medium_fp}",
            "observed": low_medium_fp,
            "ok": low_medium_fp <= max_low_medium_fp,
        },
    ]
    if median_latency is not None:
        checks.append(
            {
                "metric": "median_latency_seconds",
                "detail": "replay start -> first alert persisted",
                "target": f"<= {max_latency:.2f}",
                "observed": median_latency,
                "ok": median_latency <= max_latency,
            }
        )
    if entity_accuracy is not None:
        checks.append(
            {
                "metric": "entity_accuracy",
                "detail": f"{sum(1 for ok in attribution if ok)}/{len(attribution)} TP runs on the correct entity",
                "target": f">= {min_entity:.2f}",
                "observed": entity_accuracy,
                "ok": entity_accuracy >= min_entity,
            }
        )

    passed = bool(scored or clean) and all(check["ok"] for check in checks)

    return {
        "generated_at": iso_from_ts(now_ts()),
        "kind": "netsentry-acceptance-report",
        "phase": 4,
        "host": platform.node(),
        "platform": platform.platform(),
        "source": "replay-benchmark",
        "replay_speed": replay_speed,
        "targets": dict(config.targets),
        "totals": {
            "runs": len(runs),
            "tp": len(tp),
            "fn": len(fn),
            "clean": len(clean),
            "false_positive": len(false_positive),
            "skipped": len(skipped),
            "error": len(errors),
        },
        "metrics": {
            "tp_rate": None if tp_rate is None else round(tp_rate, 2),
            "median_latency_seconds": median_latency,
            "entity_accuracy": entity_accuracy,
            "false_positive_runs": len(false_positive),
            "benign_high_alerts": len(high_fp_runs),
            "benign_low_medium_alerts": low_medium_fp,
            "unexpected_alerts": sum(len(run.unexpected_alerts) for run in runs),
        },
        "checks": checks,
        "passed": passed,
        "missed": [
            {
                "scenario": run.scenario,
                "pcap": run.pcap,
                "missed_rules": run.missed_rules,
                "detected_rules": run.detected_rules,
            }
            for run in fn + errors
        ],
        "skipped": [
            {"scenario": run.scenario, "pcap": run.pcap, "reason": "no process attribution in replay"}
            for run in skipped
        ],
        "partial": [
            {
                "scenario": run.scenario,
                "pcap": run.pcap,
                "matched_rules": run.matched_rules,
                "missed_rules": run.missed_rules,
            }
            for run in tp
            if run.missed_rules
        ],
        "unexpected": [
            {
                "scenario": run.scenario,
                "rule_id": alert.get("rule_id"),
                "entity_key": alert.get("entity_key"),
                "severity": alert.get("severity"),
            }
            for run in runs
            for alert in run.unexpected_alerts
        ],
        "runs": [run.as_dict() for run in runs],
    }


def render_markdown(summary: dict[str, Any]) -> str:
    """Render the report as Markdown (ready to paste into README/docs)."""
    totals = summary["totals"]
    verdict = "PASS" if summary["passed"] else "FAIL"

    lines: list[str] = [
        "# NetSentry acceptance report (Phase 4)",
        "",
        f"* Generated: {summary['generated_at']}",
        f"* Source: `{summary['source']}` (labelled pcaps, real detection pipeline)",
        f"* Replay speed: `{summary.get('replay_speed', 0.0)}` "
        f"({'as-fast, rate compressed' if float(summary.get('replay_speed', 0.0) or 0.0) <= 0 else 'original rate'})",
        f"* Host: `{summary['host']}` - {summary['platform']}",
        f"* Runs: {totals['runs']} (TP {totals['tp']}, FN {totals['fn']}, "
        f"clean {totals['clean']}, FP {totals['false_positive']}, "
        f"skipped {totals['skipped']}, error {totals['error']})",
        "",
        f"## Verdict: **{verdict}**",
        "",
        "| Metric | Target | Observed | Detail | Result |",
        "|---|---|---|---|---|",
    ]
    for check in summary["checks"]:
        mark = "PASS" if check["ok"] else "FAIL"
        lines.append(
            f"| `{check['metric']}` | {check['target']} | "
            f"{_fmt(check['observed'])} | {check['detail']} | {mark} |"
        )

    lines += [
        "",
        "## Per-run results",
        "",
        "| Scenario | Pcap | Packets | Outcome | Rules fired | Latency (s) | Entity ok |",
        "|---|---|---|---|---|---|---|",
    ]
    for run in summary["runs"]:
        fired = ", ".join(run["detected_rules"]) or "—"
        entity = "n/a" if run["entity_ok"] is None else ("yes" if run["entity_ok"] else "NO")
        lines.append(
            f"| `{run['scenario']}` | {_name(run['pcap'])} | "
            f"{run['packets']} | {run['outcome']} | {fired} | "
            f"{_fmt(run['latency_seconds'])} | {entity} |"
        )

    if summary["missed"]:
        lines += ["", "## Missed / failed runs", ""]
        for item in summary["missed"]:
            rules = ", ".join(item["missed_rules"]) or "—"
            lines.append(
                f"* `{item['scenario']}` ({_name(item['pcap'])}) - missing: {rules}; "
                f"fired: {', '.join(item['detected_rules']) or 'nothing'}"
            )

    if summary.get("partial"):
        lines += ["", "## Partial detections (TP, but some expected rules missing)", ""]
        for item in summary["partial"]:
            lines.append(
                f"* `{item['scenario']}` ({_name(item['pcap'])}) - fired: "
                f"{', '.join(item['matched_rules'])}; missing: {', '.join(item['missed_rules'])}"
            )

    if summary["skipped"]:
        lines += ["", "## Skipped", ""]
        for item in summary["skipped"]:
            lines.append(f"* `{item['scenario']}` ({_name(item['pcap'])}) - {item['reason']}")

    unexpected = summary["unexpected"]
    lines += [
        "",
        "## Unexpected alerts",
        "",
        f"Total: {len(unexpected)} (alerts on benign runs are false positives; "
        "extra alerts on malicious runs are only unexpected — the detection is not wrong).",
    ]
    for item in unexpected[:20]:
        lines.append(
            f"* `{item['scenario']}` -> `{item['rule_id']}` on `{item['entity_key']}` "
            f"({item['severity']})"
        )
    if len(unexpected) > 20:
        lines.append(f"* … {len(unexpected) - 20} more")

    lines += [
        "",
        "## Limitations (honest)",
        "",
        "* The numbers come from **generated lab traffic**, not real Kali. This is the",
        "  pipeline's acceptance proof, not real-world detection proof.",
        "* Every pcap is replayed on a fresh DB + fresh feature state, so real-sensor",
        "  cross-run baseline/cooldown effects are not measured.",
        "* `latency` = the pipeline delay from replay start until the first alert is persisted.",
        "  The wall-clock latency from a live attack's T0 to detection will be higher.",
        "* Process-entity rules (`NS-C2-001`, `NS-EXFIL-001`) need socket->PID",
        "  attribution, which replay never produces - those runs are `skipped`.",
        "* Fast replay (`--speed 0`) compresses wall-clock time: 150s of benign",
        "  activity is processed in ~1s. Window-based volume rules (such as",
        "  `NS-DNS-002`) can fire for that reason alone, so confirm a benign-run alert",
        "  with `--speed 1.0` before treating it as a real false positive.",
        "* The metric targets come from `config/evaluation.yaml`; changing a target can",
        "  change the verdict (not the numbers).",
        "",
    ]
    return "\n".join(lines)
