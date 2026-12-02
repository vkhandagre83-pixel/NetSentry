"""Host resource counters used by the health panel."""

from __future__ import annotations

import psutil


class ResourceCollector:
    def __init__(self) -> None:
        self._last_net = None

    def snapshot(self) -> dict[str, float]:
        try:
            cpu = psutil.cpu_percent(interval=None)
            mem = psutil.virtual_memory()
            net = psutil.net_io_counters()

            sent_rate = recv_rate = 0.0
            if self._last_net is not None:
                sent_rate = max(0.0, net.bytes_sent - self._last_net.bytes_sent)
                recv_rate = max(0.0, net.bytes_recv - self._last_net.bytes_recv)
            self._last_net = net

            return {
                "cpu_percent": round(cpu, 2),
                "memory_percent": round(mem.percent, 2),
                "memory_used_mb": round(mem.used / (1024 * 1024), 1),
                "net_sent_bytes": int(net.bytes_sent),
                "net_recv_bytes": int(net.bytes_recv),
                "net_sent_delta": int(sent_rate),
                "net_recv_delta": int(recv_rate),
                "process_count": len(psutil.pids()),
            }
        except Exception:  # pragma: no cover
            return {"cpu_percent": 0.0, "memory_percent": 0.0}
