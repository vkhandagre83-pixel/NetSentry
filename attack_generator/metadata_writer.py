"""Write ground-truth metadata next to each generated pcap.

Metadata is the ONLY place labels live. Detection never reads it - it exists for
training and evaluation (offline supervised learning, as per design step 02).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .traffic_generator import ScenarioRun


def write_metadata(path: Path | str, run: ScenarioRun, extra: dict[str, Any] | None = None) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "scenario": run.name,
        "risk_class": run.risk_class,
        "packet_count": run.packet_count,
        "started_at": run.started_at,
        "ended_at": run.ended_at,
        "duration_seconds": round(run.ended_at - run.started_at, 3),
        "events": run.events,
        "meta": run.meta,
    }
    if extra:
        payload.update(extra)

    with target.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, default=str)
    return target


def read_metadata(path: Path | str) -> dict[str, Any]:
    with Path(path).open("r", encoding="utf-8") as handle:
        return json.load(handle)
