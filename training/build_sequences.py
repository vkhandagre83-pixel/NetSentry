"""Build the labelled window dataset from generated lab scenarios.

Yeh asli feature pipeline (PacketParser -> normalize_packet -> FeatureEngine)
use karta hai, isliye training aur live detection ka feature space same hai.
"""

from __future__ import annotations

import json
import random
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from attack_generator.config_loader import (
    PROJECT_ROOT,
    enabled_scenarios,
    load_generator_config,
    run_seed,
)
from attack_generator.main import generate_run
from attack_generator.randomizer import Randomizer
from attack_generator.traffic_generator import ScenarioRun

from netsentry.capture.packet_parser import PacketParser
from netsentry.correlation.event_normalizer import normalize_packet
from netsentry.correlation.sequence_builder import SequenceBuilder, event_label
from netsentry.features.feature_engine import FeatureEngine
from netsentry.settings import CaptureSettings, load_yaml
from training.label_sequences import RISK_CLASSES, label_window, next_label_after


@dataclass(slots=True)
class Window:
    run_id: str
    ts: float
    entity_key: str
    features: dict[str, float]
    labels: dict[str, int] = field(default_factory=dict)
    next_event: str | None = None

    def to_json(self) -> str:
        return json.dumps(
            {
                "run_id": self.run_id,
                "ts": self.ts,
                "entity_key": self.entity_key,
                "features": self.features,
                "labels": self.labels,
                "next_event": self.next_event,
            }
        )


def _settings() -> dict[str, Any]:
    forecasting = load_yaml("forecasting.yaml")
    defaults = {
        "window_seconds": 30,
        "horizon_seconds": 60,
        "step_seconds": 1.0,
        "post_roll_seconds": 90,
        "min_events": 3,
        "out_dir": "data/training",
    }
    defaults.update(forecasting.get("dataset") or {})
    return defaults


def build_run_windows(
    run: ScenarioRun,
    run_id: str,
    window_seconds: int = 30,
    horizon_seconds: float = 60,
    step_seconds: float = 1.0,
    post_roll_seconds: float = 90,
    min_events: int = 3,
) -> list[Window]:
    parser = PacketParser(CaptureSettings(ip_hint="192.168.56.1"))
    engine = FeatureEngine(max_window_seconds=max(window_seconds * 3, 180))
    sequences = SequenceBuilder(20)

    packets = sorted(run.packets, key=lambda pkt: float(pkt.time))

    # Pehle saare packets parse karo: Label A (next event) ke liye poora timeline
    # chahiye, warna incremental loop mein sirf past events dikhte hain.
    observations = []
    for packet in packets:
        record = parser.parse(packet, iface_name="generator")
        if record is not None:
            observations.append(normalize_packet(record))

    timeline: dict[str, list[tuple[float, str]]] = {}
    for observation in observations:
        timeline.setdefault(observation.src_ip, []).append(
            (observation.ts, event_label(observation))
        )

    effective_end = run.ended_at + float(post_roll_seconds)
    index = 0
    t = run.started_at
    windows: list[Window] = []

    while t <= effective_end:
        while index < len(observations) and observations[index].ts <= t:
            observation = observations[index]
            index += 1
            engine.ingest(observation)
            sequences.record("source_ip", observation.src_ip, observation.ts, event_label(observation))

        for ip in engine.keys("source_ip", active_within_seconds=window_seconds, now=t):
            snapshot = engine.snapshot("source_ip", ip, window_seconds, now=t)
            if snapshot.event_count < min_events:
                continue
            windows.append(
                Window(
                    run_id=run_id,
                    ts=t,
                    entity_key=ip,
                    features=dict(snapshot.features),
                    labels=label_window(
                        run.events,
                        t,
                        horizon_seconds,
                        effective_end,
                        feature_window_seconds=window_seconds,
                    ),
                    next_event=next_label_after(timeline.get(ip, []), t),
                )
            )
        t += float(step_seconds)

    return windows


def build_dataset(
    config: dict[str, Any] | None = None,
    variants: int | None = None,
    include_normal: bool = True,
    verbose: bool = True,
) -> list[Window]:
    config = config or load_generator_config()
    opts = _settings()
    variants = int(variants or config.get("variants", 4))

    names = list(enabled_scenarios(config))
    if include_normal and (config.get("normal") or {}).get("enabled", True):
        names.append("normal")

    base_seed = int(config.get("seed", 1337))
    all_windows: list[Window] = []

    for name in names:
        for variant in range(variants):
            seed = run_seed(base_seed, name, variant)
            # t0=0 -> dataset completely deterministic (wall clock se independent)
            run = generate_run(name, config, seed, t0=0.0)
            run_id = f"{name}-{variant:02d}"
            windows = build_run_windows(
                run,
                run_id=run_id,
                window_seconds=int(opts["window_seconds"]),
                horizon_seconds=float(opts["horizon_seconds"]),
                step_seconds=float(opts["step_seconds"]),
                post_roll_seconds=float(opts["post_roll_seconds"]),
                min_events=int(opts["min_events"]),
            )
            all_windows.extend(windows)
            if verbose:
                print(f"  {run_id:<24} packets={run.packet_count:<5} windows={len(windows)}")

    if verbose:
        print(f"\nTotal windows: {len(all_windows)} from {len(names) * variants} runs")
    return all_windows


def dataset_path() -> Path:
    return PROJECT_ROOT / _settings()["out_dir"] / "windows.jsonl"


def get_dataset(reuse: bool = True) -> list[Window]:
    """Saved dataset reuse karo (deterministic hai), warna naya build karo."""
    path = dataset_path()
    if reuse and path.exists():
        return load_dataset(path)
    return build_dataset()


def save_dataset(windows: list[Window], path: Path | str | None = None) -> Path:
    target = Path(path) if path else dataset_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as handle:
        for window in windows:
            handle.write(window.to_json() + "\n")
    return target


def load_dataset(path: Path | str | None = None) -> list[Window]:
    target = Path(path) if path else dataset_path()
    windows: list[Window] = []
    with target.open("r", encoding="utf-8") as handle:
        for line in handle:
            payload = json.loads(line)
            windows.append(
                Window(
                    run_id=payload["run_id"],
                    ts=payload["ts"],
                    entity_key=payload["entity_key"],
                    features=payload["features"],
                    labels=payload["labels"],
                    next_event=payload.get("next_event"),
                )
            )
    return windows


def class_balance(windows: list[Window]) -> dict[str, dict[str, int]]:
    balance: dict[str, dict[str, int]] = {}
    for name in RISK_CLASSES:
        values = [window.labels.get(name, -1) for window in windows]
        balance[name] = {
            "positive": sum(1 for value in values if value == 1),
            "negative": sum(1 for value in values if value == 0),
            "unknown": sum(1 for value in values if value == -1),
        }
    return balance


def split_by_run(
    windows: list[Window],
    train_ratio: float = 0.7,
    val_ratio: float = 0.15,
    seed: int = 42,
):
    """Run-level split, scenario-wise stratified.

    Alphabetical split galat tha (saare port_scan runs ek hi split mein chale
    jaate the). Ab har scenario ke andar runs shuffle hoke 70/15/15 mein baante
    jaate hain, aur ek run ki overlapping windows ek hi split mein rehti hain.
    """
    groups: dict[str, set[str]] = {}
    for window in windows:
        scenario = window.run_id.rsplit("-", 1)[0]
        groups.setdefault(scenario, set()).add(window.run_id)

    rng = random.Random(seed)
    train_runs: set[str] = set()
    val_runs: set[str] = set()
    test_runs: set[str] = set()

    for scenario in sorted(groups):
        runs = sorted(groups[scenario])
        rng.shuffle(runs)
        count = len(runs)
        n_train = max(1, int(round(count * train_ratio)))
        n_val = max(1, int(round(count * val_ratio))) if count >= 3 else 0
        if n_train + n_val >= count:
            n_train = max(1, count - n_val - 1)
        train_runs.update(runs[:n_train])
        val_runs.update(runs[n_train : n_train + n_val])
        test_runs.update(runs[n_train + n_val :])

    train = [window for window in windows if window.run_id in train_runs]
    val = [window for window in windows if window.run_id in val_runs]
    test = [window for window in windows if window.run_id in test_runs]
    return (train, val, test), (train_runs, val_runs, test_runs)


def main() -> int:
    started = time.time()
    print("Dataset build (labelled lab scenarios):")
    windows = build_dataset()
    path = save_dataset(windows)
    print(f"\nSaved: {path}")
    print("\nClass balance:")
    for name, counts in class_balance(windows).items():
        print(f"  {name:<22} pos={counts['positive']:<5} neg={counts['negative']:<5} unknown={counts['unknown']}")
    print(f"\nDone in {time.time() - started:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
