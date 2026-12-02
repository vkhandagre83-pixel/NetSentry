#!/usr/bin/env python
"""NetSentry entry point.

Examples:
    python run_netsentry.py doctor
    python run_netsentry.py run
    python run_netsentry.py replay --pcap captures/kali_scan.pcap --speed 1
"""

from __future__ import annotations

import sys
from pathlib import Path

# Editable install ke bina bhi chale - src/ ko path par daal do
ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
if SRC.exists() and str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.main import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
