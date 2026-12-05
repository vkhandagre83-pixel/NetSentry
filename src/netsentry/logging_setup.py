"""Logging setup: console + rotating file handler."""

from __future__ import annotations

import logging
import logging.handlers
import os
import sys
from pathlib import Path

_CONFIGURED = False

FORMAT = "%(asctime)s | %(levelname)-7s | %(name)-28s | %(message)s"
DATEFMT = "%Y-%m-%d %H:%M:%S"


def setup_logging(log_file: Path | str | None = None, level: str | None = None) -> logging.Logger:
    """Idempotent logging init. Short on the console, full detail in the file."""
    global _CONFIGURED
    root = logging.getLogger()
    if _CONFIGURED:
        return logging.getLogger("netsentry")

    log_level = (level or os.getenv("NETSENTRY_LOG_LEVEL", "INFO")).upper()
    root.setLevel(logging.DEBUG)

    console = logging.StreamHandler(stream=sys.stdout)
    console.setLevel(getattr(logging, log_level, logging.INFO))
    console.setFormatter(logging.Formatter(FORMAT, DATEFMT))
    root.addHandler(console)

    if log_file:
        path = Path(log_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            path, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8"
        )
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(logging.Formatter(FORMAT, DATEFMT))
        root.addHandler(file_handler)

    # Reduce library noise
    for noisy in ("scapy", "scapy.runtime", "urllib3", "watchfiles", "asyncio", "matplotlib"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    _CONFIGURED = True
    return logging.getLogger("netsentry")


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"netsentry.{name}" if not name.startswith("netsentry") else name)
