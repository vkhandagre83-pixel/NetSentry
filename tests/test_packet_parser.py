from __future__ import annotations

import pytest

from netsentry.capture.packet_parser import PacketParser, _extract_http
from netsentry.settings import CaptureSettings

scapy = pytest.importorskip("scapy.all")


@pytest.fixture()
def parser() -> PacketParser:
    cfg = CaptureSettings(ip_hint="192.168.56.1")
    return PacketParser(cfg)


def test_tcp_syn_inbound(parser: PacketParser) -> None:
    packet = (
        scapy.Ether()
        / scapy.IP(src="192.168.56.50", dst="192.168.56.1")
        / scapy.TCP(sport=41234, dport=22, flags="S")
    )
    record = parser.parse(packet, iface_name="Ethernet 3")

    assert record is not None
    assert record.protocol == "TCP"
    assert record.src_ip == "192.168.56.50"
    assert record.dst_port == 22
    assert record.direction == "inbound"
    assert "S" in record.tcp_flags
    assert record.length > 0


def test_outbound_direction(parser: PacketParser) -> None:
    packet = (
        scapy.Ether()
        / scapy.IP(src="192.168.56.1", dst="1.1.1.1")
        / scapy.TCP(sport=51515, dport=443, flags="S")
    )
    record = parser.parse(packet)
    assert record is not None
    assert record.direction == "outbound"


def test_icmp_is_parsed(parser: PacketParser) -> None:
    packet = scapy.Ether() / scapy.IP(src="192.168.56.50", dst="192.168.56.1") / scapy.ICMP()
    record = parser.parse(packet)
    assert record is not None
    assert record.protocol == "ICMP"
    assert record.dst_port == 0


def test_dns_qname_extracted(parser: PacketParser) -> None:
    packet = (
        scapy.Ether()
        / scapy.IP(src="192.168.56.1", dst="8.8.8.8")
        / scapy.UDP(sport=53535, dport=53)
        / scapy.DNS(rd=1, qd=scapy.DNSQR(qname="abcdefghijklmnop.tunnel.example.com"))
    )
    record = parser.parse(packet)
    assert record is not None
    assert record.dns_qname == "abcdefghijklmnop.tunnel.example.com"
    assert record.dst_port == 53


def test_non_ip_packet_ignored(parser: PacketParser) -> None:
    packet = scapy.Ether() / scapy.ARP()
    assert parser.parse(packet) is None


def test_http_host_header_parsed() -> None:
    payload = (
        b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n"
        b"Cookie: session=secret\r\nUser-Agent: test\r\n\r\n"
    )
    method, host = _extract_http(payload)
    assert method == "GET"
    assert host == "example.com"


def test_tls_sni_extracted(parser: PacketParser, monkeypatch) -> None:
    # Minimal ClientHello with server_name extension
    import struct

    sni = b"internal.example.com"
    sni_entry = struct.pack("!H", 3 + len(sni)) + b"\x00" + struct.pack("!H", len(sni)) + sni
    ext = struct.pack("!HH", 0x0000, len(sni_entry)) + sni_entry
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack("!H", len(ext)) + ext
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake

    packet = (
        scapy.Ether()
        / scapy.IP(src="192.168.56.1", dst="203.0.113.10")
        / scapy.TCP(sport=52000, dport=443, flags="PA")
        / record
    )
    parsed = parser.parse(packet)
    assert parsed is not None
    assert parsed.tls_sni == "internal.example.com"
