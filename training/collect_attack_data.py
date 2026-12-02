"""Generate labelled attack pcaps into data/attack_runs.

    python -m training.collect_attack_data
    python -m training.collect_attack_data --variants 10
"""

from __future__ import annotations

import argparse

from attack_generator.main import generate_all


def main() -> int:
    parser = argparse.ArgumentParser(description="Labelled attack scenario pcaps")
    parser.add_argument("--variants", type=int, default=None)
    parser.add_argument("--out", default=None)
    args = parser.parse_args()

    results = generate_all(variants=args.variants, out_dir=args.out, only=None)
    attacks = [item for item in results if item["risk_class"]]
    print(f"\n{len(results)} files ({len(attacks)} labelled attack runs)")
    for item in attacks[:8]:
        print(f"  {item['scenario']:<20} {item['packets']:>5} pkts  {item['duration_seconds']:>6.1f}s")
    if len(attacks) > 8:
        print(f"  ... {len(attacks) - 8} more")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
