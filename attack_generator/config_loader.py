"""Load config/attack_generator.yaml with sane defaults."""

from __future__ import annotations

import zlib
from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PATH = PROJECT_ROOT / "config" / "attack_generator.yaml"


def run_seed(base_seed: int, scenario: str, variant: int) -> int:
    """Stable per-variant seed.

    `hash("port_scan")` process ke saath badalta hai (PYTHONHASHSEED), isliye purane
    code mein "deterministic dataset" vaastav mein har run par alag tha. crc32
    platform/process dono par same rehta hai.
    """
    offset = zlib.crc32(str(scenario).encode("utf-8")) % 1000
    return int(base_seed) + int(variant) * 97 + offset


def load_generator_config(path: Path | str | None = None) -> dict[str, Any]:
    config_path = Path(path) if path else DEFAULT_PATH
    if not config_path.exists():
        raise FileNotFoundError(f"attack generator config nahi mila: {config_path}")
    with config_path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if not isinstance(data, dict):
        raise ValueError("attack_generator.yaml ka top-level mapping hona chahiye")

    data.setdefault("seed", 1337)
    data.setdefault("output_dir", "data/attack_runs")
    data.setdefault("variants", 4)
    data.setdefault("scenarios", {})
    data.setdefault("lab", {})
    data.setdefault("normal", {})
    return data


def scenario_config(config: dict[str, Any], name: str) -> dict[str, Any]:
    spec = dict((config.get("scenarios") or {}).get(name) or {})
    spec.setdefault("enabled", True)
    # lab block ko scenario ke andar merge karo (convenience keys)
    lab = config.get("lab") or {}
    for key in ("sensor_ip", "attacker_ip", "internal_hosts", "resolver_ip", "web_ips", "external_c2", "external_exfil"):
        spec.setdefault(key, lab.get(key))
    return spec


def enabled_scenarios(config: dict[str, Any]) -> list[str]:
    return [
        name
        for name, spec in (config.get("scenarios") or {}).items()
        if (spec or {}).get("enabled", True)
    ]
