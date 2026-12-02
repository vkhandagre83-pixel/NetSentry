"""Bridge between HostSample dataclasses and storage rows."""

from __future__ import annotations

from typing import Iterable

from ..models import HostSampleRow
from ..schemas import HostSample


def build_host_samples(samples: Iterable[HostSample], min_cpu: float = 0.0) -> list[HostSampleRow]:
    rows: list[HostSampleRow] = []
    for sample in samples:
        if sample.cpu_percent < min_cpu and sample.connections == 0:
            continue
        rows.append(
            HostSampleRow(
                ts=sample.ts,
                pid=sample.pid,
                process_name=sample.process_name,
                username=sample.username,
                cpu_percent=sample.cpu_percent,
                memory_mb=sample.memory_mb,
                connections=sample.connections,
            )
        )
    return rows
