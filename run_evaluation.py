#!/usr/bin/env python
"""NetSentry acceptance evaluation entry point (Phase 4).

Thin wrapper so the root-level name from the project workflow document works too:

    python run_evaluation.py --limit 1 --out data/evaluation/acceptance_report.md
    python run_evaluation.py --scenario normal --limit 1 --speed 1.0
    python run_evaluation.py --pcap data/kali_scan.pcap --label port_scan

`python run_netsentry.py evaluate ...` runs exactly the same command.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
if SRC.exists() and str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.main import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main(["evaluate", *sys.argv[1:]]))
