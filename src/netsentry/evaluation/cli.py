"""Implementation of `run_netsentry.py evaluate`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..logging_setup import setup_logging
from .benchmark import RunResult, evaluate_labelled_runs, run_pcap
from .expectations import load_evaluation_config
from .report import render_markdown, summarise

DEFAULT_DIR = "data/attack_runs"


def _print_run(result: RunResult) -> None:
    fired = ", ".join(result.detected_rules) or "-"
    latency = "n/a" if result.latency_seconds is None else f"{result.latency_seconds:.2f}s"
    print(
        f"  {result.scenario:<20} {result.outcome:<14} alerts={len(result.alerts):<3} "
        f"latency={latency:<7} rules={fired}"
    )


def run(args: Any, settings: Any) -> int:
    """Run the evaluation, print the console summary and (optionally) write the report."""
    setup_logging(settings.paths.log_file, "WARNING")
    config = load_evaluation_config(getattr(args, "config", None))
    speed = float(getattr(args, "speed", 0.0) or 0.0)

    if getattr(args, "pcap", None):
        label = str(getattr(args, "label", None) or "adhoc")
        pcap = Path(args.pcap)
        if not pcap.exists():
            print(f"pcap not found: {pcap}")
            return 1
        print(f"\nAd-hoc run: {pcap.name} (label={label})")
        results = [run_pcap(pcap, label, config, settings, speed=speed)]
    else:
        directory = Path(getattr(args, "dir", None) or DEFAULT_DIR)
        if not directory.is_absolute():
            directory = settings.project_root / directory
        only = list(getattr(args, "scenario", None) or [])
        limit = getattr(args, "limit", None)
        print(f"\nLabelled runs: {directory}")
        results = evaluate_labelled_runs(
            directory,
            config,
            settings,
            only=only or None,
            limit_per_scenario=limit,
            progress=lambda scenario, pcap: print(f"  replay: {scenario} <- {pcap.name}"),
            speed=speed,
        )

    if not results:
        print("No run was evaluated (no meta.json and no pcap found).")
        return 1

    summary = summarise(results, config, replay_speed=speed)
    print("\nResults:")
    for result in results:
        _print_run(result)

    totals = summary["totals"]
    metrics = summary["metrics"]
    print(
        f"\nRuns={totals['runs']} TP={totals['tp']} FN={totals['fn']} "
        f"FP={totals['false_positive']} skipped={totals['skipped']} error={totals['error']}"
    )
    print(
        f"tp_rate={metrics['tp_rate']} "
        f"median_latency={metrics['median_latency_seconds']}s "
        f"entity_accuracy={metrics['entity_accuracy']}"
    )
    print("\nAcceptance:")
    for check in summary["checks"]:
        mark = "PASS" if check["ok"] else "FAIL"
        observed = "n/a" if check["observed"] is None else check["observed"]
        print(f"  [{mark}] {check['metric']:<24} target {check['target']:<10} observed {observed}")
    print(f"\nVerdict: {'PASS' if summary['passed'] else 'FAIL'}")

    markdown = render_markdown(summary)
    out = getattr(args, "out", None)
    if out:
        target = Path(out)
        if not target.is_absolute():
            target = settings.project_root / target
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(markdown, encoding="utf-8")
        json_path = target.with_suffix(".json")
        json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print(f"\nReport: {target}\nJSON:   {json_path}")

    if getattr(args, "json", False):
        print(json.dumps(summary, indent=2))

    return 0 if summary["passed"] else 1
