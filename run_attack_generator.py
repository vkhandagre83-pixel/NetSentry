#!/usr/bin/env python
"""Labelled lab scenario generator.

Examples:
    python run_attack_generator.py list
    python run_attack_generator.py generate
    python run_attack_generator.py generate --scenario port_scan --variants 3
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
for path in (ROOT, SRC):
    if path.exists() and str(path) not in sys.path:
        sys.path.insert(0, str(path))

from attack_generator.main import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
