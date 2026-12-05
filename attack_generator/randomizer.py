"""Seeded randomisation so every run is reproducible and slightly different."""

from __future__ import annotations

import random
import string


class Randomizer:
    def __init__(self, seed: int = 1337) -> None:
        self.seed = int(seed)
        self.rng = random.Random(self.seed)

    # ----------------------------------------------------------------- timing --
    def jitter(self, value: float, spread_ratio: float = 0.15) -> float:
        low = value * (1.0 - spread_ratio)
        high = value * (1.0 + spread_ratio)
        return max(0.01, self.rng.uniform(low, high))

    def start_offset(self, max_seconds: float = 3.0) -> float:
        return self.rng.uniform(0.0, max_seconds)

    # ------------------------------------------------------------------ ports --
    def source_port(self) -> int:
        return self.rng.randint(32768, 60999)

    # ----------------------------------------------------------------- labels --
    def tunnel_label(self, length: int = 55) -> str:
        """A high-entropy base32 label like a DNS tunnel."""
        alphabet = string.ascii_lowercase + string.digits
        return "".join(self.rng.choice(alphabet) for _ in range(length))

    def qname(self, domain: str) -> str:
        return f"{self.rng.choice(['a', 'cdn', 'sync', 'up'])}{self.rng.randint(0, 9)}.{domain}"

    def payload(self, size: int) -> bytes:
        return bytes(self.rng.getrandbits(8) for _ in range(min(size, 4096))) * max(1, size // 4096 + 1)

    def choice(self, items):
        return self.rng.choice(list(items))
