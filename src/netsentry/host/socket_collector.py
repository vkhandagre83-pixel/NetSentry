"""Periodically rebuild the socket table used for packet -> process correlation.

Windows par full socket list ke liye admin rights chahiye. Non-admin par bhi
kuch connections milte hain; baaki flows 'unknown process' rehte hain (by design).
"""

from __future__ import annotations

import socket
import threading

import psutil

from ..correlation.correlation_engine import SocketTable
from ..logging_setup import get_logger

log = get_logger("host.sockets")


class SocketCollector:
    def __init__(self, refresh_seconds: float = 2.0) -> None:
        self.refresh_seconds = max(0.5, float(refresh_seconds))
        self.table = SocketTable()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.connection_counts: dict[int, int] = {}
        self.last_error: str | None = None

    # ------------------------------------------------------------------ build --
    def refresh_once(self) -> int:
        connections = []
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError) as exc:
            self.last_error = f"access denied: {exc}"
            log.debug("net_connections access denied (non-admin?): %s", exc)
            return 0
        except Exception as exc:  # pragma: no cover
            self.last_error = str(exc)
            return 0

        counts: dict[int, int] = {}
        for conn in connections:
            if conn.pid:
                counts[conn.pid] = counts.get(conn.pid, 0) + 1
        self.connection_counts = counts
        self.table.rebuild(connections, proto_resolver=self._proto)
        self.last_error = None
        return len(connections)

    @staticmethod
    def _proto(conn) -> str:
        try:
            return "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
        except Exception:
            return "TCP"

    # ------------------------------------------------------------------ thread --
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="netsentry-sockets", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        self.refresh_once()
        while not self._stop.wait(self.refresh_seconds):
            self.refresh_once()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)

    def lookup(self, src_ip: str, src_port: int, dst_ip: str, dst_port: int, proto: str):
        return self.table.lookup(src_ip, src_port, dst_ip, dst_port, proto)
