"""Parse a Scapy packet into a slim PacketRecord.

Design rules (from runtime flow doc):
  * payload kabhi store nahi hota - sirf selected metadata
  * cookies / authorization headers drop
  * qname / SNI / Host header truncate hote hain
"""

from __future__ import annotations

import struct
from typing import Any

from ..logging_setup import get_logger
from ..schemas import PacketRecord
from ..utils import local_ip_addresses, truncate

log = get_logger("capture.parser")

HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ")


def _extract_sni(payload: bytes) -> str | None:
    """TLS ClientHello se SNI nikaalo (no decryption, header parse only)."""
    try:
        if len(payload) < 45 or payload[0] != 0x16:  # handshake record
            return None
        if payload[5] != 0x01:  # client_hello
            return None

        idx = 9  # record(5) + handshake_type(1) + handshake_len(3)
        idx += 2  # client_version
        idx += 32  # random

        session_id_len = payload[idx]
        idx += 1 + session_id_len

        cipher_len = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2 + cipher_len

        comp_len = payload[idx]
        idx += 1 + comp_len

        if idx + 2 > len(payload):
            return None
        ext_total = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2
        end = min(len(payload), idx + ext_total)

        while idx + 4 <= end:
            ext_type, ext_len = struct.unpack("!HH", payload[idx : idx + 4])
            idx += 4
            if idx + ext_len > end:
                break
            if ext_type == 0x0000:  # server_name
                block = payload[idx : idx + ext_len]
                if len(block) >= 5:
                    name_len = struct.unpack("!H", block[3:5])[0]
                    raw = block[5 : 5 + name_len]
                    # SNI ASCII hota hai; "idna" codec trailing dot par crash karta hai
                    return raw.decode("ascii", errors="ignore").strip() or None
                return None
            idx += ext_len
    except (struct.error, IndexError, ValueError):
        return None
    return None


def _extract_http(payload: bytes) -> tuple[str | None, str | None]:
    """Method + Host header (headers only, no body)."""
    try:
        first_line_end = payload.find(b"\r\n")
        if first_line_end < 0:
            first_line_end = min(len(payload), 512)
        head = payload[:first_line_end]
        method = head.split(b" ")[0].decode("ascii", errors="ignore") if b" " in head else None

        header_end = payload.find(b"\r\n\r\n")
        header_block = payload[: header_end if header_end > 0 else min(len(payload), 2048)]
        for line in header_block.split(b"\r\n")[1:]:
            if line.lower().startswith(b"host:"):
                return method, line[5:].strip().decode("ascii", errors="ignore") or None
        return method, None
    except Exception:
        return None, None


class PacketParser:
    """Stateless parser; local IPs cached for direction decisions."""

    def __init__(self, capture_settings: Any) -> None:
        self.cfg = capture_settings
        self._local_ips: set[str] = set()
        self._local_ips_ts = 0.0

    # ------------------------------------------------------------------ local --
    def local_ips(self) -> set[str]:
        import time

        if not self._local_ips or time.time() - self._local_ips_ts > 60:
            self._local_ips = local_ip_addresses()
            if self.cfg.ip_hint:
                self._local_ips.add(self.cfg.ip_hint)
            self._local_ips_ts = time.time()
        return self._local_ips

    def direction(self, src_ip: str, dst_ip: str) -> str:
        local = self.local_ips()
        src_local = src_ip in local
        dst_local = dst_ip in local
        if src_local and dst_local:
            return "internal"
        if src_local:
            return "outbound"
        if dst_local:
            return "inbound"
        return "other"

    # ------------------------------------------------------------------ parse --
    def parse(self, packet: Any, iface_name: str = "") -> PacketRecord | None:
        """Scapy packet -> PacketRecord. Non-IP packets par None."""
        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.layers.inet6 import IPv6

        try:
            if packet.haslayer(IP):
                ip_layer = packet[IP]
                src_ip, dst_ip = ip_layer.src, ip_layer.dst
                length = int(ip_layer.len) if ip_layer.len else len(packet)
            elif packet.haslayer(IPv6):
                ip_layer = packet[IPv6]
                src_ip, dst_ip = ip_layer.src, ip_layer.dst
                length = int(ip_layer.plen) if ip_layer.plen else len(packet)
            else:
                return None

            ts = float(packet.time)
            protocol = "OTHER"
            tcp_flags = ""
            src_port = dst_port = 0
            payload = b""

            if packet.haslayer(TCP):
                tcp = packet[TCP]
                protocol = "TCP"
                src_port, dst_port = int(tcp.sport), int(tcp.dport)
                tcp_flags = str(tcp.flags)
                raw = packet.getlayer("Raw")
                payload = bytes(raw.load) if raw is not None else b""
            elif packet.haslayer(UDP):
                udp = packet[UDP]
                protocol = "UDP"
                src_port, dst_port = int(udp.sport), int(udp.dport)
                raw = packet.getlayer("Raw")
                payload = bytes(raw.load) if raw is not None else b""
            elif packet.haslayer(ICMP):
                protocol = "ICMP"

            record = PacketRecord(
                ts=ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                length=length,
                tcp_flags=tcp_flags,
                direction=self.direction(src_ip, dst_ip),
                iface=iface_name,
            )

            # ---------------------------------------------------------- DNS --
            if self.cfg.parse_dns and protocol == "UDP" and 53 in (src_port, dst_port):
                self._parse_dns(packet, record)

            # --------------------------------------------------------- HTTP --
            if self.cfg.parse_http and protocol == "TCP" and payload and dst_port in (80, 8080, 8000, 8888):
                if payload[:8].startswith(HTTP_METHODS):
                    method, host = _extract_http(payload)
                    record.http_method = truncate(method, 16)
                    record.http_host = truncate(host, self.cfg.max_metadata_string)

            # ---------------------------------------------------------- TLS --
            if self.cfg.parse_tls and protocol == "TCP" and payload and dst_port == 443:
                sni = _extract_sni(payload)
                if sni:
                    record.tls_sni = truncate(sni, self.cfg.max_metadata_string)

            return record
        except Exception as exc:  # pragma: no cover - malformed packet
            log.debug("packet parse error: %s", exc)
            return None

    def _parse_dns(self, packet: Any, record: PacketRecord) -> None:
        try:
            from scapy.layers.dns import DNS

            if not packet.haslayer(DNS):
                return
            dns = packet[DNS]
            if dns.qr != 0 or dns.qd is None:
                return

            # scapy >= 2.8 mein qd PacketListField hai, purane versions mein object
            query = dns.qd
            if not hasattr(query, "qname"):
                try:
                    query = query[0] if len(query) else None
                except (TypeError, IndexError):
                    query = None
            if query is None:
                return

            qname = getattr(query, "qname", None)
            if isinstance(qname, bytes):
                qname = qname.decode("ascii", errors="ignore")
            if not qname:
                return
            qname = str(qname).rstrip(".")
            record.dns_qname = truncate(qname, max(self.cfg.max_metadata_string, 512))
            record.dns_qtype = str(getattr(query, "qtype", "") or "")
        except Exception as exc:  # pragma: no cover
            log.debug("dns parse error: %s", exc)
