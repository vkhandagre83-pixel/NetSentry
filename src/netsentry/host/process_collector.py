"""Sample running processes with psutil (PID, name, cpu, memory, user)."""

from __future__ import annotations

import psutil

from ..logging_setup import get_logger
from ..schemas import HostSample
from ..utils import now_ts

log = get_logger("host.processes")


class ProcessCollector:
    def __init__(self, top_n: int = 25) -> None:
        self.top_n = top_n
        self._name_cache: dict[int, str] = {}

    def name_for(self, pid: int | None) -> str | None:
        if pid is None:
            return None
        cached = self._name_cache.get(pid)
        if cached:
            return cached
        try:
            name = psutil.Process(pid).name()
            self._name_cache[pid] = name
            if len(self._name_cache) > 4000:
                self._name_cache.clear()
            return name
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return None

    def sample(self, connection_counts: dict[int, int] | None = None) -> list[HostSample]:
        ts = now_ts()
        samples: list[HostSample] = []
        attrs = ["pid", "name", "username", "cpu_percent", "memory_info", "create_time", "exe"]

        for proc in psutil.process_iter(attrs, ad_value=None):
            try:
                info = proc.info
                mem = info.get("memory_info")
                samples.append(
                    HostSample(
                        ts=ts,
                        pid=int(info["pid"]),
                        process_name=str(info.get("name") or "?"),
                        username=str(info.get("username") or "") or None,
                        cpu_percent=float(info.get("cpu_percent") or 0.0),
                        memory_mb=round((mem.rss / (1024 * 1024)) if mem else 0.0, 2),
                        connections=int((connection_counts or {}).get(info["pid"], 0)),
                        create_time=float(info["create_time"]) if info.get("create_time") else None,
                        exe=str(info.get("exe") or "") or None,
                    )
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, KeyError, TypeError):
                continue

        samples.sort(key=lambda s: (s.cpu_percent, s.memory_mb), reverse=True)
        return samples[: self.top_n]
