"""Map network packets onto owning processes using a socket snapshot.

Keys:
  ("o", local_port, remote_ip, remote_port, proto)  -> outbound client socket
  ("i", local_port, remote_ip, remote_port, proto)  -> inbound (server) socket
  ("l", local_port, proto)                          -> listening socket
"""

from __future__ import annotations

from typing import Any, Callable

from ..logging_setup import get_logger

log = get_logger("correlation.sockets")


class SocketTable:
    NAME_CACHE_MAX = 4096

    def __init__(self) -> None:
        self._map: dict[tuple, tuple[int | None, str | None]] = {}
        self._listen: dict[tuple, tuple[int | None, str | None]] = {}
        # pid -> process name cache: a rebuild runs every 2s (and on demand), so
        # calling psutil.Process(pid).name() for every connection was wasteful.
        self._names: dict[int, str] = {}
        self.version = 0
        self.size = 0

    # ------------------------------------------------------------------ build --
    def rebuild(self, connections: list[Any], proto_resolver: Callable[[Any], str] | None = None) -> None:
        mapping: dict[tuple, tuple[int | None, str | None]] = {}
        listening: dict[tuple, tuple[int | None, str | None]] = {}

        for conn in connections:
            try:
                pid = int(conn.pid) if conn.pid else None
                name = None  # the name is resolved lazily (on lookup, with a cache)

                proto = proto_resolver(conn) if proto_resolver else "TCP"
                laddr = conn.laddr
                raddr = conn.raddr
                l_port = int(getattr(laddr, "port", 0) or 0)

                if not raddr or not getattr(raddr, "ip", ""):
                    if l_port:
                        listening[("l", l_port, "ANY")] = (pid, name)
                        listening.setdefault(("l", l_port, proto), (pid, name))
                        # Windows' UDP table has no remote address for connected
                        # sockets, so no 5-tuple key can be built for them. The
                        # local port is still unique per socket, and for outbound
                        # traffic it is the sender - see the lookup fallback.
                        if proto == "UDP":
                            mapping.setdefault(("p", l_port, "UDP"), (pid, name))
                    continue

                r_ip = str(raddr.ip).split("%")[0]
                r_port = int(getattr(raddr, "port", 0) or 0)

                mapping[("o", l_port, r_ip, r_port, proto)] = (pid, name)
                mapping[("i", l_port, r_ip, r_port, proto)] = (pid, name)
                mapping.setdefault(("o", l_port, r_ip, r_port, "ANY"), (pid, name))
                mapping.setdefault(("i", l_port, r_ip, r_port, "ANY"), (pid, name))
                # last-resort keys (port only)
                mapping.setdefault(("p", l_port, proto), (pid, name))
            except (AttributeError, TypeError, ValueError):
                continue

        self._map = mapping
        self._listen = listening
        self.version += 1
        self.size = len(mapping)

    # ----------------------------------------------------------------- lookup --
    def lookup(
        self,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        proto: str,
        allow_listen_fallback: bool = True,
    ) -> tuple[int | None, str | None]:
        """Outbound first, then inbound, then the listening fallback.

        `allow_listen_fallback=False` for outbound flows: if something listened on
        local port 4444, a connection to port 4444 on the remote host was attributed
        to that listener (wrong PID).
        """
        candidates = (
            ("o", src_port, dst_ip, dst_port, proto),
            ("o", src_port, dst_ip, dst_port, "ANY"),
            ("i", dst_port, src_ip, src_port, proto),
            ("i", dst_port, src_ip, src_port, "ANY"),
        )
        for key in candidates:
            hit = self._map.get(key)
            if hit:
                return self._resolve(hit)
        if not allow_listen_fallback:
            # Outbound UDP: fall back to the local source port. `allow_listen_fallback`
            # is False only for outbound traffic, which is what makes this safe - an
            # inbound packet's source port belongs to the remote host, not to us.
            if str(proto).upper() == "UDP":
                for key in (("p", src_port, "UDP"), ("p", src_port, "ANY")):
                    hit = self._map.get(key)
                    if hit:
                        return self._resolve(hit)
            return (None, None)
        listen = self._listen.get(("l", dst_port, proto)) or self._listen.get(("l", dst_port, "ANY"))
        if listen:
            return self._resolve(listen)
        return (None, None)

    def _resolve(self, hit: tuple[int | None, str | None]) -> tuple[int | None, str | None]:
        """Return (pid, name); the name comes from the cache, on a miss once from psutil."""
        pid, name = hit
        if pid is None:
            return hit
        if name is not None:
            return pid, name
        cached = self._names.get(pid)
        if cached is None:
            try:
                import psutil

                cached = psutil.Process(pid).name()
            except Exception:
                cached = ""
            if len(self._names) >= self.NAME_CACHE_MAX:
                self._names.clear()
            self._names[pid] = cached
        return pid, (cached or None)


class CorrelationEngine:
    """Thin wrapper: SocketTable + packet enrichment."""

    def __init__(self) -> None:
        self.table = SocketTable()

    def correlate(self, record) -> None:
        pid, name = self.table.lookup(
            record.src_ip, record.src_port, record.dst_ip, record.dst_port, record.protocol
        )
        if pid is not None:
            record.process_pid = pid
            record.process_name = name
