"""Attack generator entry point.

Default mode is **offline**: har scenario ka pcap + ground-truth metadata likhta
hai. Koi real packet wire par nahi jaata, isliye safe aur reproducible hai.

    python run_attack_generator.py list
    python run_attack_generator.py generate
    python run_attack_generator.py generate --scenario port_scan --variants 3
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from .config_loader import (
    PROJECT_ROOT,
    enabled_scenarios,
    load_generator_config,
    run_seed,
    scenario_config,
)
from .metadata_writer import write_metadata
from .process_simulator import simulated_identity
from .randomizer import Randomizer
from .scenarios import BUILDERS, get_builder
from .traffic_generator import ScenarioRun, build_normal, build_pcap


def generate_run(scenario: str, config: dict, seed: int, t0: float | None = None) -> ScenarioRun:
    """Ek scenario run packets ke saath banao (koi file write nahi)."""
    rng = Randomizer(seed)
    start = float(t0 if t0 is not None else time.time()) + rng.start_offset(1.0)

    if scenario == "normal":
        return build_normal(config.get("normal") or {}, rng, start)

    spec = scenario_config(config, scenario)
    return get_builder(scenario)(spec, rng, start)


def save_run(run: ScenarioRun, out_dir: Path, index: int, seed: int) -> dict:
    stem = f"{run.name}_{index:02d}"
    pcap_path = build_pcap(out_dir / f"{stem}.pcap", run.packets)
    meta_path = write_metadata(
        out_dir / f"{stem}.meta.json",
        run,
        extra={"seed": seed, "simulated_process": simulated_identity(run.risk_class)},
    )
    return {
        "scenario": run.name,
        "risk_class": run.risk_class,
        "pcap": str(pcap_path),
        "meta": str(meta_path),
        "packets": run.packet_count,
        "duration_seconds": round(run.ended_at - run.started_at, 2),
    }


def generate_all(
    config: dict | None = None,
    variants: int | None = None,
    out_dir: Path | str | None = None,
    only: list[str] | None = None,
) -> list[dict]:
    config = config or load_generator_config()
    variants = int(variants or config.get("variants", 4))
    target_dir = Path(out_dir or config.get("output_dir", "data/attack_runs"))
    if not target_dir.is_absolute():
        target_dir = PROJECT_ROOT / target_dir
    target_dir.mkdir(parents=True, exist_ok=True)

    names = list(only) if only else enabled_scenarios(config)
    if (config.get("normal") or {}).get("enabled", True) and (not only or "normal" in only):
        if "normal" not in names:
            names.append("normal")

    base_seed = int(config.get("seed", 1337))
    results: list[dict] = []
    for name in names:
        for index in range(variants):
            seed = run_seed(base_seed, name, index)
            run = generate_run(name, config, seed)
            results.append(save_run(run, target_dir, index, seed))
    return results


def _print_list(config: dict) -> None:
    print("\nAvailable scenarios:")
    for name in enabled_scenarios(config):
        spec = config["scenarios"][name]
        print(f"  {name:<20} class={name:<20} keys={sorted(spec.keys())[:6]}")
    if (config.get("normal") or {}).get("enabled", True):
        print(f"  {'normal':<20} class=None (benign baseline)")
    print(f"\nRegistered builders: {sorted(BUILDERS)}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run_attack_generator",
        description="Labelled lab scenarios (offline pcap + ground truth) - no live attacks",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("list", help="scenarios dikhao")

    gen = sub.add_parser("generate", help="pcap + metadata generate karo")
    gen.add_argument("--scenario", action="append", help="scenario name (repeatable)")
    gen.add_argument("--variants", type=int, default=None)
    gen.add_argument("--out", default=None)
    gen.add_argument("--json", action="store_true", help="machine-readable output")

    args = parser.parse_args(argv)
    command = args.command or "list"
    config = load_generator_config()

    if command == "list":
        _print_list(config)
        return 0

    results = generate_all(
        config=config,
        variants=args.variants,
        out_dir=args.out,
        only=args.scenario,
    )
    if args.json:
        print(json.dumps(results, indent=2))
        return 0

    print(f"\n{len(results)} run(s) generate hue:")
    for item in results:
        print(
            f"  {Path(item['pcap']).name:<28} {item['packets']:>5} packets  "
            f"{item['duration_seconds']:>6.1f}s  class={item['risk_class']}"
        )
    print("\nReplay karo:  python run_netsentry.py replay --pcap <file>.pcap\n")
    return 0
