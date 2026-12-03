"""Phase 4 evaluation tests: ground truth, scoring, report, aur ek real replay.

Scoring tests fabricated alert dicts par chalte hain (fast). Last test asli
pipeline se ek generated port_scan pcap replay karta hai - koi mock detector
nahi, taaki benchmark ka end-to-end path verify ho.
"""

from __future__ import annotations

import json

import pytest

from netsentry.evaluation.benchmark import RunResult, discover_labelled_runs, evaluate_labelled_runs
from netsentry.evaluation.expectations import load_evaluation_config
from netsentry.evaluation.report import render_markdown, summarise


def make_alert(rule_id: str, entity: str = "192.168.56.50", ts: float = 1004.5) -> dict:
    return {
        "rule_id": rule_id,
        "entity_key": entity,
        "entity_type": "source_ip",
        "ts": ts,
        "severity": "high",
    }


def make_run(
    scenario: str,
    expected: tuple[str, ...] = (),
    alerts: list[dict] | None = None,
    entity: str | None = None,
    process_attribution: bool = False,
    started_at: float = 1000.0,
) -> RunResult:
    return RunResult(
        scenario=scenario,
        pcap=f"{scenario}.pcap",
        expected_rules=expected,
        expected_entity=entity,
        process_attribution_required=process_attribution,
        alerts=list(alerts or []),
        started_at=started_at,
    )


# ----------------------------------------------------------- ground truth ----
def test_expectations_come_from_config() -> None:
    config = load_evaluation_config()

    port_scan = config.for_scenario("port_scan")
    assert port_scan.expected_rules == ("NS-RECON-001",)
    assert port_scan.expected_entity == "192.168.56.50"

    assert config.for_scenario("normal").benign is True
    assert config.for_scenario("c2_beaconing").process_attribution_required is True
    assert config.target("min_tp_rate") == pytest.approx(0.89)
    assert config.target("max_median_latency_seconds") == pytest.approx(15.0)
    assert config.target("max_benign_high_alerts") == pytest.approx(0)
    assert config.target("max_benign_low_medium_alerts") == pytest.approx(2)


def test_unknown_scenario_scores_without_expectations() -> None:
    config = load_evaluation_config()

    unknown = config.for_scenario("never_heard_of_it")
    assert unknown.expected_rules == ()
    assert unknown.benign is True


# ---------------------------------------------------------------- scoring ----
def test_run_outcome_scoring() -> None:
    detected = make_run(
        "port_scan",
        expected=("NS-RECON-001",),
        alerts=[make_alert("NS-RECON-001"), make_alert("NS-DNS-002")],
        entity="192.168.56.50",
    )
    assert detected.outcome == "tp"
    assert detected.matched_rules == ["NS-RECON-001"]
    assert detected.missed_rules == []
    assert len(detected.unexpected_alerts) == 1
    assert detected.latency_seconds == pytest.approx(4.5)
    assert detected.entity_ok is True

    missed = make_run("dns_tunneling", expected=("NS-DNS-001",), alerts=[])
    assert missed.outcome == "fn"
    assert missed.missed_rules == ["NS-DNS-001"]
    assert missed.latency_seconds is None
    assert missed.entity_ok is None

    wrong_entity = make_run(
        "port_scan",
        expected=("NS-RECON-001",),
        alerts=[make_alert("NS-RECON-001", entity="192.168.56.99")],
        entity="192.168.56.50",
    )
    assert wrong_entity.entity_ok is False

    benign = make_run("normal", alerts=[])
    assert benign.outcome == "clean"

    false_positive = make_run("normal", alerts=[make_alert("NS-ANOM-001")])
    assert false_positive.outcome == "false_positive"
    assert len(false_positive.unexpected_alerts) == 1

    skipped = make_run("c2_beaconing", expected=("NS-C2-001",), process_attribution=True)
    assert skipped.outcome == "skipped"
    assert skipped.missed_rules == ["NS-C2-001"]


# ----------------------------------------------------------------- report ----
def test_report_fails_when_targets_missed() -> None:
    config = load_evaluation_config()
    results = [
        make_run("port_scan", ("NS-RECON-001",), [make_alert("NS-RECON-001")], entity="192.168.56.50"),
        make_run("dns_tunneling", ("NS-DNS-001",), []),
        make_run("normal", alerts=[make_alert("NS-ANOM-001", entity="192.168.56.70", ts=1001.0)]),
    ]

    summary = summarise(results, config)
    markdown = render_markdown(summary)

    assert summary["totals"]["tp"] == 1
    assert summary["totals"]["fn"] == 1
    assert summary["metrics"]["tp_rate"] == pytest.approx(0.5)
    assert summary["passed"] is False
    checks = {check["metric"]: check for check in summary["checks"]}
    assert checks["tp_rate"]["ok"] is False
    assert checks["benign_high_alerts"]["ok"] is False
    assert "**FAIL**" in markdown
    assert "NS-DNS-001" in markdown, "missed rule report mein dikhna chahiye"


def test_report_passes_when_targets_met_and_keeps_evidence() -> None:
    config = load_evaluation_config()
    results = []
    for index in range(9):
        rule = "NS-RECON-001" if index < 5 else "NS-DNS-001"
        scenario = "port_scan" if index < 5 else "dns_tunneling"
        entity = "192.168.56.50" if index < 5 else "192.168.56.61"
        results.append(
            make_run(scenario, (rule,), [make_alert(rule, entity=entity, ts=1002.0)], entity=entity)
        )
    results.append(make_run("normal", alerts=[]))

    summary = summarise(results, config)
    markdown = render_markdown(summary)

    assert summary["passed"] is True
    assert summary["metrics"]["tp_rate"] == pytest.approx(1.0)
    assert summary["metrics"]["median_latency_seconds"] == pytest.approx(2.0)
    assert summary["metrics"]["entity_accuracy"] == pytest.approx(1.0)
    assert "**PASS**" in markdown
    assert "## Limitations (honest)" in markdown, "limitations report se gayab na hon"


def test_report_without_scored_runs_is_not_a_pass() -> None:
    config = load_evaluation_config()
    summary = summarise([make_run("normal", alerts=[])], config)

    assert summary["passed"] is False
    assert summary["metrics"]["tp_rate"] is None


# -------------------------------------------------------------- discovery ----
def test_discover_labelled_runs_reads_meta_and_limits(tmp_path) -> None:
    for index, scenario in enumerate(["port_scan", "port_scan", "normal"]):
        stem = f"{scenario}_{index:02d}"
        (tmp_path / f"{stem}.pcap").write_bytes(b"")
        (tmp_path / f"{stem}.meta.json").write_text(
            json.dumps({"scenario": scenario}), encoding="utf-8"
        )

    pairs = discover_labelled_runs(tmp_path)
    assert len(pairs) == 3

    limited = discover_labelled_runs(tmp_path, limit_per_scenario=1)
    assert [scenario for _, scenario in limited] == ["normal", "port_scan"]

    only = discover_labelled_runs(tmp_path, only=["port_scan"])
    assert {scenario for _, scenario in only} == {"port_scan"}


# ------------------------------------------------------------- real replay ---
def test_benchmark_replays_generated_port_scan(workdir, tmp_path) -> None:
    """End-to-end: labelled pcap -> asli pipeline -> TP + attribution."""
    pytest.importorskip("scapy.all")
    from attack_generator.config_loader import load_generator_config
    from attack_generator.main import generate_run
    from attack_generator.traffic_generator import build_pcap

    generator_config = load_generator_config()
    run = generate_run("port_scan", generator_config, seed=7, t0=0.0)
    pcap = build_pcap(tmp_path / "port_scan_00.pcap", run.packets)
    (tmp_path / "port_scan_00.meta.json").write_text(
        json.dumps({"scenario": "port_scan"}), encoding="utf-8"
    )

    results = evaluate_labelled_runs(tmp_path, load_evaluation_config(), workdir)

    assert len(results) == 1
    result = results[0]
    assert result.error is None, result.error
    assert result.packets == run.packet_count
    assert result.outcome == "tp"
    assert "NS-RECON-001" in result.detected_rules
    assert result.entity_ok is True
    assert result.latency_seconds is not None
