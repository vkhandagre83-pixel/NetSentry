"""Maintain the last N event labels per entity.

Model A (next-event prediction) needs exactly this sequence. In Phase 1 it is
only recorded/read; in Phase 2 the model trains on it.
"""

from __future__ import annotations

import threading
from collections import deque

DEFAULT_LENGTH = 20


def event_label(observation) -> str:
    """Observation -> discrete event class (Model A's label space).

    Coarse classes are used (not per-port): per-port labels create thousands of
    classes, the model cannot learn from them and stratify fails.
    The design example also shows a coarse class like "dns_query".
    """
    if observation.dns_qname:
        return "dns_query"
    if observation.proto == "ICMP":
        return "icmp"
    if observation.is_syn:
        return "tcp_syn"
    if observation.is_rst:
        return "tcp_reset"
    if observation.is_fin:
        return "tcp_close"
    if observation.proto == "UDP":
        return "udp_datagram"
    if observation.is_ack:
        return "tcp_ack"
    return "tcp_data"


class SequenceBuilder:
    def __init__(self, max_length: int = DEFAULT_LENGTH) -> None:
        self.max_length = max_length
        self._sequences: dict[tuple[str, str], deque[tuple[float, str]]] = {}
        self._lock = threading.Lock()

    def record(self, entity_type: str, entity_key: str, ts: float, label: str) -> None:
        with self._lock:
            seq = self._sequences.setdefault((entity_type, entity_key), deque(maxlen=self.max_length))
            seq.append((ts, label))

    def get(self, entity_type: str, entity_key: str) -> list[str]:
        with self._lock:
            seq = self._sequences.get((entity_type, entity_key))
            return [label for _ts, label in seq] if seq else []

    def get_full(self, entity_type: str, entity_key: str) -> list[tuple[float, str]]:
        with self._lock:
            return list(self._sequences.get((entity_type, entity_key), []))

    def entities(self) -> list[tuple[str, str]]:
        with self._lock:
            return list(self._sequences.keys())

    def prune(self, older_than_ts: float) -> int:
        removed = 0
        with self._lock:
            for key in list(self._sequences.keys()):
                seq = self._sequences[key]
                while seq and seq[0][0] < older_than_ts:
                    seq.popleft()
                if not seq:
                    del self._sequences[key]
                    removed += 1
        return removed
