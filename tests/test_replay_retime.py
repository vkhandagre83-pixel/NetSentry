from __future__ import annotations

import time

import pytest

from netsentry.capture.capture_health import CaptureHealth
from netsentry.capture.packet_parser import PacketParser
from netsentry.capture.sniffer import Sniffer
from netsentry.settings import CaptureSettings

scapy = pytest.importorskip("scapy.all")


def write_old_pcap(path) -> None:
    packet = (
        scapy.Ether()
        / scapy.IP(src="192.168.56.50", dst="192.168.56.1")
        / scapy.TCP(sport=40000, dport=22, flags="S")
    )
    packet.time = 1000.0  # bahut purana
    scapy.wrpcap(str(path), [packet])


def test_replay_retimes_old_pcap(tmp_path) -> None:
    """Purani pcap replay karne par events 'ab' par aane chahiye."""
    pcap = tmp_path / "old.pcap"
    write_old_pcap(pcap)

    captured = []
    sniffer = Sniffer(CaptureSettings(replay_retime=True), lambda rec, name: captured.append(rec), CaptureHealth())

    processed = sniffer.run_replay(pcap, PacketParser(CaptureSettings()))

    assert processed == 1
    assert captured[0].ts > time.time() - 10


def test_replay_can_keep_original_timestamps(tmp_path) -> None:
    pcap = tmp_path / "old.pcap"
    write_old_pcap(pcap)

    captured = []
    sniffer = Sniffer(CaptureSettings(replay_retime=False), lambda rec, name: captured.append(rec), CaptureHealth())

    sniffer.run_replay(pcap, PacketParser(CaptureSettings()))

    assert captured[0].ts == pytest.approx(1000.0, abs=0.001)
