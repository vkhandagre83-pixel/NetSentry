"""Thread-safe capture/queue counters, exposed to the API and dashboard."""

from __future__ import annotations

import threading
import time
from collections import deque

from ..utils import now_ts


class CaptureHealth:
    """Counters + short rolling window for packets/second."""

    def __init__(self, window_seconds: int = 10) -> None:
        self._lock = threading.Lock()
        self._packets = 0
        self._flows = 0
        self._alerts = 0
        self._dropped = 0
        self._errors = 0
        self._started = now_ts()
        self._recent: deque[tuple[float, int]] = deque(maxlen=12000)
        self._window = window_seconds
        self.last_error: str | None = None
        self.interface = ""
        self.mode = "monitor-only"

    # ---------------------------------------------------------------- record --
    def record_packet(self, length: int = 0) -> None:
        with self._lock:
            self._packets += 1
            self._recent.append((time.monotonic(), length))

    def record_flow(self, count: int = 1) -> None:
        with self._lock:
            self._flows += count

    def record_alert(self, count: int = 1) -> None:
        with self._lock:
            self._alerts += count

    def record_drop(self, count: int = 1) -> None:
        with self._lock:
            self._dropped += count

    def record_error(self, message: str) -> None:
        with self._lock:
            self._errors += 1
            self.last_error = str(message)[:300]

    # ------------------------------------------------------------------ read --
    @property
    def packets(self) -> int:
        with self._lock:
            return self._packets

    @property
    def flows(self) -> int:
        with self._lock:
            return self._flows

    @property
    def alerts(self) -> int:
        with self._lock:
            return self._alerts

    @property
    def dropped(self) -> int:
        with self._lock:
            return self._dropped

    @property
    def errors(self) -> int:
        with self._lock:
            return self._errors

    @property
    def uptime_seconds(self) -> float:
        return now_ts() - self._started

    def packets_per_second(self) -> float:
        cutoff = time.monotonic() - self._window
        with self._lock:
            recent = [ts for ts, _ in self._recent if ts >= cutoff]
        if not recent:
            return 0.0
        span = max(1.0, time.monotonic() - recent[0])
        return round(len(recent) / span, 2)

    def snapshot(self) -> dict:
        return {
            "mode": self.mode,
            "interface": self.interface,
            "packets_seen": self.packets,
            "flows_seen": self.flows,
            "alerts_raised": self.alerts,
            "queue_dropped": self.dropped,
            "capture_errors": self.errors,
            "packets_per_second": self.packets_per_second(),
            "uptime_seconds": round(self.uptime_seconds, 1),
            "last_error": self.last_error,
        }
