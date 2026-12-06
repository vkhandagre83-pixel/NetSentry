"""Regression: a beacon stays regular when the C2 server answers.

Before the fix, connection starts were counted from both directions. Every reply
from the server became an extra "connection" whose first packet arrived a few
milliseconds after the request, so the gaps alternated 0 / 2.8 s and
``interval_cv`` landed on 1.0 - ``NS-C2-001`` could never fire against a live C2
server, only against a destination that never answered.
"""

from __future__ import annotations

from netsentry.correlation.event_normalizer import Observation
from netsentry.features.feature_engine import FeatureEngine

INTERVAL = 2.8
REPLY_DELAY = 0.01
CALLBACK = "192.168.56.101"
SENSOR = "192.168.56.1"
PID = 4242


def make_obs(
    ts: float,
    direction: str,
    src_port: int,
    dst_port: int,
    src: str = SENSOR,
    dst: str = CALLBACK,
    length: int = 60,
    flags: str = "",
    pid: int | None = PID,
) -> Observation:
    return Observation(
        ts=ts,
        src_ip=src,
        dst_ip=dst,
        src_port=src_port,
        dst_port=dst_port,
        proto="TCP",
        length=length,
        direction=direction,
        flags=flags,
        dns_qname=None,
        pid=pid,
        process_name="python.exe" if pid else None,
        is_syn="S" in flags and "A" not in flags,
        is_ack="A" in flags,
        is_rst="R" in flags,
        is_fin="F" in flags,
        is_auth_port=dst_port in {22, 445, 3389},
        is_admin_port=dst_port in {445, 3389},
    )


def beacon_with_replies(engine: FeatureEngine, connections: int = 10) -> None:
    """A process beacons every INTERVAL seconds and the server answers each time."""
    base = 1000.0
    for index in range(connections):
        started = base + index * INTERVAL
        engine.ingest(make_obs(started, "outbound", 40000 + index, 4444, flags="S"))
        engine.ingest(
            make_obs(
                started + REPLY_DELAY,
                "inbound",
                4444,
                40000 + index,
                src=CALLBACK,
                dst=SENSOR,
                flags="SA",
            )
        )


def test_beacon_with_server_replies_keeps_regular_interval() -> None:
    engine = FeatureEngine()
    beacon_with_replies(engine)

    snapshot = engine.snapshot("process", str(PID), 300, now=1000.0 + 120)

    assert snapshot.features["connections"] == 10
    assert snapshot.features["interval_cv"] <= 0.30


def test_inbound_replies_alone_are_not_counted_as_connections() -> None:
    engine = FeatureEngine()
    for index in range(10):
        engine.ingest(
            make_obs(
                1000.0 + index * INTERVAL,
                "inbound",
                4444,
                50000 + index,
                src=CALLBACK,
                dst=SENSOR,
            )
        )

    snapshot = engine.snapshot("process", str(PID), 300, now=1000.0 + 120)

    assert snapshot.features["connections"] == 0
    assert snapshot.features["bytes_in"] > 0


def test_reply_bytes_still_count_towards_the_process_totals() -> None:
    engine = FeatureEngine()
    beacon_with_replies(engine, connections=4)

    snapshot = engine.snapshot("process", str(PID), 300, now=1000.0 + 60)

    assert snapshot.features["bytes_out"] == 4 * 60
    assert snapshot.features["bytes_in"] == 4 * 60
