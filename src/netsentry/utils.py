"""Small shared helpers: time, IP handling, statistics, formatting."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import time
from datetime import datetime, timezone
from typing import Any, Iterable, Sequence

import psutil


# --------------------------------------------------------------------------- #
# time
# --------------------------------------------------------------------------- #
def now_ts() -> float:
    """Epoch seconds (float). Poora project isi clock par chalta hai."""
    return time.time()


def iso_from_ts(ts: float | None) -> str | None:
    """Epoch seconds -> local-ish ISO string (dashboard ke liye)."""
    if ts is None:
        return None
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).astimezone().isoformat(timespec="seconds")


def ts_from_iso(value: str) -> float:
    return datetime.fromisoformat(value).timestamp()


def fmt_duration(seconds: float) -> str:
    seconds = max(0.0, float(seconds))
    if seconds < 60:
        return f"{seconds:.0f}s"
    if seconds < 3600:
        return f"{seconds / 60:.0f}m"
    if seconds < 86400:
        return f"{seconds / 3600:.1f}h"
    return f"{seconds / 86400:.1f}d"


# --------------------------------------------------------------------------- #
# IP handling
# --------------------------------------------------------------------------- #
def local_ip_addresses() -> set[str]:
    """Is host ke saare IPv4/IPv6 addresses (loopback included)."""
    found: set[str] = {"127.0.0.1", "::1"}
    try:
        for _iface, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family in (psutil.AF_LINK,):
                    continue
                raw = (addr.address or "").split("%")[0]
                if raw:
                    found.add(raw)
    except Exception:  # pragma: no cover - platform specific
        pass
    return found


def is_private_ip(ip: str) -> bool:
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return parsed.is_private or parsed.is_loopback or parsed.is_link_local


def is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def ip_in_cidrs(ip: str, cidrs: Iterable[str]) -> bool:
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for cidr in cidrs:
        try:
            if parsed in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


# --------------------------------------------------------------------------- #
# statistics
# --------------------------------------------------------------------------- #
def shannon_entropy(text: str) -> float:
    """Bits per character. DNS tunnel detection ke liye useful."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def coefficient_of_variation(values: Sequence[float]) -> float:
    """std / mean. Beacon regularity: chhota value = regular interval."""
    clean = [float(v) for v in values if v is not None]
    if len(clean) < 2:
        return 1.0
    mean = sum(clean) / len(clean)
    if mean <= 0:
        return 1.0
    variance = sum((v - mean) ** 2 for v in clean) / len(clean)
    return math.sqrt(variance) / mean


def clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    return max(low, min(high, float(value)))


def safe_div(numerator: float, denominator: float, default: float = 0.0) -> float:
    try:
        if denominator == 0:
            return default
        return numerator / denominator
    except Exception:  # pragma: no cover
        return default


# --------------------------------------------------------------------------- #
# privacy + formatting
# --------------------------------------------------------------------------- #
def hash_identifier(value: str, salt: str | None = None) -> str:
    salt = salt or os.getenv("NETSENTRY_HASH_SALT", "netsentry")
    digest = hashlib.sha256(f"{salt}:{value}".encode("utf-8")).hexdigest()
    return f"h:{digest[:16]}"


def truncate(text: str | None, limit: int = 256) -> str | None:
    if text is None:
        return None
    text = str(text)
    return text if len(text) <= limit else text[: max(0, limit - 3)] + "..."


def human_bytes(value: float) -> str:
    value = float(value or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(value) < 1024.0:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} PB"


def dumps(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, default=str)


def loads(payload: str | None, default: Any = None) -> Any:
    if not payload:
        return default
    try:
        return json.loads(payload)
    except (TypeError, ValueError):
        return default
