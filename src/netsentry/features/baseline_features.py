"""Track first-seen destinations so 'new destination' signals survive restarts."""

from __future__ import annotations

import json
import threading
from pathlib import Path


class BaselineTracker:
    def __init__(self, path: Path | None = None, max_entries: int = 20000) -> None:
        self.path = Path(path) if path else None
        self.max_entries = max_entries
        self._first_seen: dict[str, float] = {}
        self._lock = threading.Lock()
        self._dirty = False
        self.load()

    # ------------------------------------------------------------------- io ---
    def load(self) -> None:
        if not self.path or not self.path.exists():
            return
        try:
            with self.path.open("r", encoding="utf-8") as handle:
                data = json.load(handle)
            if isinstance(data, dict):
                self._first_seen = {str(k): float(v) for k, v in data.items()}
        except (ValueError, OSError):
            self._first_seen = {}

    def save(self) -> None:
        if not self.path or not self._dirty:
            return
        try:
            with self._lock:
                payload = dict(list(self._first_seen.items())[-self.max_entries :])
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("w", encoding="utf-8") as handle:
                json.dump(payload, handle)
            self._dirty = False
        except OSError:
            pass

    # --------------------------------------------------------------- observe --
    def observe(self, ip: str, ts: float) -> bool:
        """True if this was seen for the first time."""
        with self._lock:
            if ip in self._first_seen:
                return False
            self._first_seen[ip] = ts
            self._dirty = True
            if len(self._first_seen) > self.max_entries:
                # oldest 10% hata do
                sorted_items = sorted(self._first_seen.items(), key=lambda kv: kv[1])
                for key, _ in sorted_items[: max(1, self.max_entries // 10)]:
                    self._first_seen.pop(key, None)
            return True

    def first_seen(self, ip: str) -> float | None:
        with self._lock:
            return self._first_seen.get(ip)

    def is_new_in_window(self, ip: str, window_start: float) -> bool:
        seen = self.first_seen(ip)
        return seen is not None and seen >= window_start

    def size(self) -> int:
        with self._lock:
            return len(self._first_seen)
