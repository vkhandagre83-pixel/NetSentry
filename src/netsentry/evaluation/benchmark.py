"""Replay benchmark: score a labelled pcap by running it through the real pipeline.

No mocked detector: every run builds a `NetSentryRuntime` (parse ->
correlation -> features -> rules + anomaly -> risk), replays the pcap and writes
alerts into a fresh temp SQLite DB. It then reads the alerts back from the DB and
compares them against the ground truth (`config/evaluation.yaml`).

This is not a substitute for live Kali runs - it is the *pipeline* acceptance
proof on reproducible lab traffic. Limitations are stated plainly in the report.
"""

from __future__ import annotations

import copy
import json
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from ..logging_setup import get_logger
from ..utils import now_ts
from .expectations import EvaluationConfig

log = get_logger("evaluation.benchmark")

META_SUFFIX = ".meta.json"


@dataclass(slots=True)
class RunResult:
    """Detection outcome of one labelled run."""

    scenario: str
    pcap: str
    expected_rules: tuple[str, ...] = ()
    expected_entity: str | None = None
    process_attribution_required: bool = False
    packets: int = 0
    alerts: list[dict[str, Any]] = field(default_factory=list)
    started_at: float = 0.0
    finished_at: float = 0.0
    error: str | None = None

    # ------------------------------------------------------------- scoring --
    @property
    def benign(self) -> bool:
        return not self.expected_rules

    @property
    def detected_rules(self) -> list[str]:
        seen: list[str] = []
        for alert in self.alerts:
            rule = str(alert.get("rule_id") or "")
            if rule and rule not in seen:
                seen.append(rule)
        return seen

    @property
    def matched_rules(self) -> list[str]:
        return [rule for rule in self.detected_rules if rule in self.expected_rules]

    @property
    def missed_rules(self) -> list[str]:
        return [rule for rule in self.expected_rules if rule not in self.detected_rules]

    @property
    def unexpected_alerts(self) -> list[dict[str, Any]]:
        return [
            alert
            for alert in self.alerts
            if str(alert.get("rule_id") or "") not in self.expected_rules
        ]

    @property
    def skipped(self) -> bool:
        """Process-entity expectations cannot be verified in replay."""
        return self.process_attribution_required and not self.matched_rules

    @property
    def outcome(self) -> str:
        if self.error:
            return "error"
        if self.skipped:
            return "skipped"
        if self.benign:
            return "false_positive" if self.alerts else "clean"
        return "tp" if self.matched_rules else "fn"

    @property
    def latency_seconds(self) -> float | None:
        """Pipeline delay from replay start until the first alert is persisted."""
        if not self.alerts or not self.started_at:
            return None
        first = min(float(alert.get("ts") or 0.0) for alert in self.alerts)
        return round(max(0.0, first - self.started_at), 2)

    @property
    def entity_ok(self) -> bool | None:
        """Did the expected rule fire on the expected entity? None = cannot check."""
        if not self.expected_entity or not self.matched_rules:
            return None
        for alert in self.alerts:
            if (
                str(alert.get("rule_id") or "") in self.expected_rules
                and str(alert.get("entity_key") or "") == self.expected_entity
            ):
                return True
        return False

    def as_dict(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario,
            "pcap": self.pcap,
            "packets": self.packets,
            "outcome": self.outcome,
            "expected_rules": list(self.expected_rules),
            "expected_entity": self.expected_entity,
            "detected_rules": self.detected_rules,
            "matched_rules": self.matched_rules,
            "missed_rules": self.missed_rules,
            "unexpected_alerts": len(self.unexpected_alerts),
            "latency_seconds": self.latency_seconds,
            "entity_ok": self.entity_ok,
            "alerts": len(self.alerts),
            "error": self.error,
        }


# --------------------------------------------------------------- discovery --
def discover_labelled_runs(
    directory: str | Path,
    only: Iterable[str] | None = None,
    limit_per_scenario: int | None = None,
) -> list[tuple[Path, str]]:
    """Find `*.meta.json` plus its pcap (keyed by scenario)."""
    root = Path(directory)
    if not root.exists():
        raise FileNotFoundError(f"labelled runs directory not found: {root}")

    wanted = {str(item) for item in only} if only else None
    counts: dict[str, int] = {}
    pairs: list[tuple[Path, str]] = []
    for meta_path in sorted(root.glob(f"*{META_SUFFIX}")):
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception as exc:  # pragma: no cover - corrupt meta
            log.warning("meta read failed (%s): %s", meta_path.name, exc)
            continue
        scenario = str((meta or {}).get("scenario") or "")
        if not scenario:
            continue
        if wanted is not None and scenario not in wanted:
            continue
        pcap = meta_path.with_name(meta_path.name[: -len(META_SUFFIX)] + ".pcap")
        if not pcap.exists():
            log.warning("pcap missing, run skip: %s", pcap.name)
            continue
        if limit_per_scenario is not None and counts.get(scenario, 0) >= limit_per_scenario:
            continue
        counts[scenario] = counts.get(scenario, 0) + 1
        pairs.append((pcap, scenario))
    return pairs


# ------------------------------------------------------------------- runner --
def run_pcap(
    pcap_path: str | Path,
    scenario: str,
    config: EvaluationConfig,
    settings: Any,
    speed: float = 0.0,
) -> RunResult:
    """Score one pcap by replaying it through the real pipeline.

    `speed=0` (default) replays as fast as possible - fast, but it compresses
    wall-clock time. `speed=1.0` replays at the original rate, which is faithful
    for window-based volume rules (but slow).
    """
    from .. import database
    from ..main import NetSentryRuntime

    expectation = config.for_scenario(scenario)
    result = RunResult(
        scenario=scenario,
        pcap=str(pcap_path),
        expected_rules=expectation.expected_rules,
        expected_entity=expectation.expected_entity,
        process_attribution_required=expectation.process_attribution_required,
    )

    tmp_dir = Path(tempfile.mkdtemp(prefix="netsentry-eval-"))
    run_settings = copy.deepcopy(settings)
    run_settings.paths.database = tmp_dir / "evaluation.db"
    run_settings.paths.log_file = tmp_dir / "evaluation.log"
    run_settings.api.enable = False
    run_settings.capture.replay_speed = float(speed or 0.0)
    run_settings.capture.replay_retime = True

    runtime = None
    try:
        runtime = NetSentryRuntime(run_settings)
        # Latency should cover the pipeline only, not runtime/model load.
        result.started_at = now_ts()
        runtime.run_forever_replay(pcap_path)
        result.packets = int(runtime.sniffer.packet_count)
        result.alerts = runtime.alerts.recent(limit=5000)
    except Exception as exc:
        result.error = str(exc)
        log.error("Replay evaluation failed (%s): %s", pcap_path, exc)
    finally:
        result.finished_at = now_ts()
        # runtime.stop() (inside the replay) also stops the sockets sampler.
        # On Windows the SQLite file stays locked until the engine is disposed,
        # and temp dir cleanup fails on that file.
        database.reset_db_module_state()
        shutil.rmtree(tmp_dir, ignore_errors=True)

    log.info(
        "Run %s: %s (mapped=%s, missed=%s, alerts=%d)",
        scenario,
        result.outcome,
        result.matched_rules,
        result.missed_rules,
        len(result.alerts),
    )
    return result


def evaluate_labelled_runs(
    directory: str | Path,
    config: EvaluationConfig,
    settings: Any,
    only: Iterable[str] | None = None,
    limit_per_scenario: int | None = None,
    progress: Callable[[str, Path], None] | None = None,
    speed: float = 0.0,
) -> list[RunResult]:
    """Evaluate every labelled run in the directory."""
    pairs = discover_labelled_runs(directory, only=only, limit_per_scenario=limit_per_scenario)
    if not pairs:
        log.warning("No labelled run found: %s", directory)
    results: list[RunResult] = []
    for pcap, scenario in pairs:
        if progress is not None:
            progress(scenario, pcap)
        results.append(run_pcap(pcap, scenario, config, settings, speed=speed))
    return results
