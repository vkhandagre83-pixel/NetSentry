"""Bounded, non-blocking queue between capture thread and processing thread.

When the queue is full a packet is dropped and the counter increases - that shows
up in capture health. This keeps memory bounded.
"""

from __future__ import annotations

import queue
from typing import Any


class BoundedQueue:
    def __init__(self, maxsize: int = 20000) -> None:
        self._queue: queue.Queue[Any] = queue.Queue(maxsize=maxsize)
        self._maxsize = maxsize
        self._enqueued = 0
        self._dropped = 0

    def put(self, item: Any) -> bool:
        try:
            self._queue.put_nowait(item)
            self._enqueued += 1
            return True
        except queue.Full:
            self._dropped += 1
            return False

    def get_batch(self, max_items: int = 500, timeout: float = 0.5) -> list[Any]:
        batch: list[Any] = []
        try:
            batch.append(self._queue.get(timeout=timeout))
        except queue.Empty:
            return batch
        while len(batch) < max_items:
            try:
                batch.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return batch

    def get(self, timeout: float | None = None) -> Any:
        return self._queue.get(timeout=timeout)

    def close(self) -> None:
        """Send the shutdown signal to the processor."""
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass

    @property
    def depth(self) -> int:
        return self._queue.qsize()

    @property
    def dropped(self) -> int:
        return self._dropped

    @property
    def enqueued(self) -> int:
        return self._enqueued

    @property
    def maxsize(self) -> int:
        return self._maxsize

    def stats(self) -> dict[str, int]:
        return {
            "depth": self.depth,
            "enqueued": self._enqueued,
            "dropped": self._dropped,
            "maxsize": self._maxsize,
        }
