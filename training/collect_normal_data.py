"""Generate benign baseline pcaps into data/normal_runs.

    python -m training.collect_normal_data --variants 6
"""

from __future__ import annotations

import argparse
from pathlib import Path

from attack_generator.config_loader import PROJECT_ROOT
from attack_generator.main import generate_all


def main() -> int:
    parser = argparse.ArgumentParser(description="Benign baseline pcaps (negative class)")
    parser.add_argument("--variants", type=int, default=6)
    args = parser.parse_args()

    out = Path(PROJECT_ROOT) / "data" / "normal_runs"
    results = generate_all(variants=args.variants, out_dir=out, only=["normal"])
    print(f"\n{len(results)} normal pcap(s) -> {out}")
    for item in results:
        print(f"  {Path(item['pcap']).name:<24} {item['packets']:>5} pkts  {item['duration_seconds']:>6.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
