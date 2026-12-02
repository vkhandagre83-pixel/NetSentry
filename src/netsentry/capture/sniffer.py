"""Live capture (Scapy + Npcap/libpcap) and offline pcap replay."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from ..logging_setup import get_logger
from ..utils import now_ts

log = get_logger("capture.sniffer")


@dataclass(slots=True)
class InterfaceInfo:
    name: str
    description: str
    ips: list[str]
    mac: str
    guid: str = ""
    is_loopback: bool = False

    def label(self) -> str:
        ips = ", ".join(self.ips) if self.ips else "no-ip"
        return f"{self.name} [{ips}]"


def list_interfaces() -> list[InterfaceInfo]:
    """Scapy ke through available capture interfaces."""
    from scapy.all import conf

    result: list[InterfaceInfo] = []
    try:
        for iface in conf.ifaces.values():
            result.append(
                InterfaceInfo(
                    name=str(getattr(iface, "name", "") or ""),
                    description=str(getattr(iface, "description", "") or ""),
                    ips=_iface_addresses(iface),
                    mac=str(getattr(iface, "mac", "") or ""),
                    guid=str(getattr(iface, "guid", "") or ""),
                    is_loopback="loopback" in str(getattr(iface, "name", "")).lower(),
                )
            )
    except Exception as exc:  # pragma: no cover
        log.warning("interfaces list karne mein error: %s", exc)
    return result


def _iface_addresses(iface) -> list[str]:
    """Scapy 2.6 -> dict{ip: netmask}; scapy 2.8 -> defaultdict{family: [ips]}."""
    addresses: list[str] = []
    raw = getattr(iface, "ips", None)

    if isinstance(raw, dict):
        for value in raw.values():
            if isinstance(value, (list, tuple, set)):
                addresses.extend(str(item) for item in value)
            elif value:
                addresses.append(str(value))
    elif raw:
        addresses.extend(str(item) for item in raw)

    primary = str(getattr(iface, "ip", "") or "")
    if primary:
        addresses.append(primary)

    cleaned: list[str] = []
    for address in addresses:
        address = address.split("/")[0].split("%")[0].strip()
        if address and address not in cleaned:
            cleaned.append(address)
    return cleaned


def resolve_interface(capture_settings: Any) -> InterfaceInfo | None:
    """ip_hint -> best interface. Confirm na ho to name fallback."""
    interfaces = list_interfaces()
    if not interfaces:
        return None

    wanted = (capture_settings.interface or "auto").strip()
    hint = (capture_settings.ip_hint or "").strip()

    if wanted.lower() != "auto":
        for iface in interfaces:
            if wanted.lower() in {iface.name.lower(), iface.guid.lower()} or wanted.lower() in iface.name.lower():
                return iface

    if hint:
        for iface in interfaces:
            if hint in iface.ips:
                return iface

    for name in capture_settings.fallback_interface_names or []:
        for iface in interfaces:
            if iface.name.lower() == str(name).lower():
                return iface

    # last resort: pehla non-loopback with an IP
    for iface in interfaces:
        if iface.ips and not iface.is_loopback:
            return iface
    return interfaces[0]


class Sniffer:
    """Blocking capture loop; caller ise thread mein chalata hai."""

    def __init__(
        self,
        capture_settings: Any,
        on_packet: Callable[[Any, str], None],
        health: Any,
        iface: InterfaceInfo | None = None,
    ) -> None:
        self.cfg = capture_settings
        self.on_packet = on_packet
        self.health = health
        self.iface = iface or resolve_interface(capture_settings)
        self._stop = threading.Event()
        self._packet_count = 0

        if self.iface:
            health.interface = self.iface.label()

    # ------------------------------------------------------------------- run --
    def run(self) -> None:
        from scapy.all import sniff

        if self.iface is None:
            self.health.record_error("koi capture interface nahi mila")
            log.error("Capture interface nahi mila. 'python run_netsentry.py doctor' chalao.")
            return

        log.info("Live capture shuru: %s | filter=%s", self.iface.label(), self.cfg.bpf_filter)
        backoff = 1.0
        while not self._stop.is_set():
            try:
                sniff(
                    iface=self.iface.name,
                    filter=self.cfg.bpf_filter or None,
                    prn=self._handle,
                    store=False,
                    promisc=self.cfg.promiscuous,
                    stop_filter=lambda _pkt: self._stop.is_set(),
                )
                backoff = 1.0
            except PermissionError as exc:
                self.health.record_error(f"permission denied: {exc}")
                log.error(
                    "Capture permission denied. Npcap install hai? Terminal ko "
                    "Administrator ke roop mein chalao. (%s)",
                    exc,
                )
                return
            except OSError as exc:
                self.health.record_error(str(exc))
                log.error("Capture OSError: %s", exc)
            except Exception as exc:  # pragma: no cover
                self.health.record_error(str(exc))
                log.exception("Capture loop error: %s", exc)

            if self._stop.is_set():
                break
            log.warning("Capture loop ruk gaya, %.0fs baad retry", backoff)
            time.sleep(backoff)
            backoff = min(backoff * 2, 30.0)

    def _handle(self, packet: Any) -> None:
        self._packet_count += 1
        iface_name = self.iface.name if self.iface else ""
        try:
            self.on_packet(packet, iface_name)
        except Exception as exc:  # pragma: no cover
            self.health.record_error(str(exc))

    def stop(self) -> None:
        self._stop.set()

    # ---------------------------------------------------------------- replay --
    def run_replay(self, pcap_path: str | Path, parser: Any) -> int:
        """Offline pcap replay. speed: 0=fast, 1.0=real-time, 4.0=4x."""
        from scapy.utils import PcapReader

        path = Path(pcap_path)
        if not path.exists():
            raise FileNotFoundError(f"pcap nahi mila: {path}")

        speed = float(self.cfg.replay_speed or 0.0)
        log.info("Replay shuru: %s (speed=%s)", path, "as-fast" if speed <= 0 else f"{speed}x")

        processed = 0
        prev_ts: float | None = None
        offset: float | None = None
        retime = bool(getattr(self.cfg, "replay_retime", True))

        with PcapReader(str(path)) as reader:
            for packet in reader:
                if self._stop.is_set():
                    break
                ts = float(getattr(packet, "time", now_ts()))
                if speed > 0 and prev_ts is not None:
                    delay = max(0.0, (ts - prev_ts) / speed)
                    if delay:
                        time.sleep(min(delay, 5.0))
                prev_ts = ts

                record = parser.parse(packet, iface_name=str(path.name))
                if record is None:
                    continue

                # Purane pcap ke timestamps ko ab par shift karo, warna rolling
                # feature windows (10s/30s/60s) khaali rehti hain aur koi rule
                # fire nahi hota. Relative spacing bilkul same rehti hai.
                if retime:
                    if offset is None:
                        offset = now_ts() - record.ts
                    record.ts += offset

                self._packet_count += 1
                self.on_packet(record, str(path.name))
                processed += 1
        log.info("Replay complete: %d packets", processed)
        return processed

    @property
    def packet_count(self) -> int:
        return self._packet_count
