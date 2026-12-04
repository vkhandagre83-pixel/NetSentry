"""Flow-close top-up attribution aur bounded `_pid_hits` ke tests.

`_attribute_flow_process` / `_note_pid_hit` ko bina poora `NetSentryRuntime`
banaye (API, DB, models, logging skip) test karte hain - sirf wahi attributes
set kar ke jo method use karte hain.
"""

from __future__ import annotations

import sys
from collections import OrderedDict
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.capture.flow_aggregator import FlowAggregator  # noqa: E402
from netsentry.features.feature_engine import FeatureEngine  # noqa: E402
from netsentry.main import NetSentryRuntime  # noqa: E402
from netsentry.schemas import FlowRecord  # noqa: E402
from netsentry.utils import now_ts  # noqa: E402

SRC_IP, SRC_PORT = "192.168.56.1", 33172
DST_IP, DST_PORT = "192.168.56.101", 4444


def _flow(**overrides) -> FlowRecord:
    now = now_ts()
    data = dict(
        flow_id="flow-1",
        ts_start=now - 0.5,
        ts_end=now,
        src_ip=SRC_IP,
        dst_ip=DST_IP,
        src_port=SRC_PORT,
        dst_port=DST_PORT,
        protocol="TCP",
        packets=100,
        bytes_out=8_000_000,
        bytes_in=2_000,
        direction="outbound",
        process_pid=None,
        process_name=None,
    )
    data.update(overrides)
    return FlowRecord(**data)


def _runtime(pid_hits=None, lookup=(None, None), max_hits: int = 1000) -> NetSentryRuntime:
    rt = object.__new__(NetSentryRuntime)  # __init__ skip - API/DB/models nahi chahiye
    rt._pid_hits = OrderedDict() if pid_hits is None else pid_hits
    rt._pid_hits_max = max_hits
    rt.features = FeatureEngine(max_window_seconds=600)
    rt.sockets = SimpleNamespace(lookup=lambda *a, **k: lookup)
    return rt


def _process_snapshot(rt: NetSentryRuntime, pid: int):
    return rt.features.snapshot("process", str(pid), 600)


def _canonical_key(flow: FlowRecord) -> tuple:
    return FlowAggregator.make_key(
        flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port, flow.protocol
    )


def test_lookup_pid_resolves_and_full_bytes_attributed():
    """PID flow par nahi tha -> close par lookup se mile aur poore bytes process ko mile."""
    rt = _runtime(lookup=(4242, "python.exe"))
    flow = _flow()

    rt._attribute_flow_process(flow)

    snap = _process_snapshot(rt, 4242)
    assert flow.process_pid == 4242
    assert flow.process_name == "python.exe"
    assert snap.event_count == 1
    assert 7_900_000 <= snap.features["bytes_out"] <= 8_100_000


def test_partial_coverage_only_missing_fraction_topped_up():
    """Aadhe packets ko per-packet PID mila tha -> sirf bacha hua hissa top-up ho."""
    flow = _flow(process_pid=4242, process_name="python.exe")
    hits = {_canonical_key(flow): 50}
    rt = _runtime(pid_hits=hits)

    rt._attribute_flow_process(flow)

    snap = _process_snapshot(rt, 4242)
    assert snap.event_count == 1
    assert 3_900_000 <= snap.features["bytes_out"] <= 4_100_000
    assert _canonical_key(flow) not in rt._pid_hits


def test_full_coverage_does_not_double_count():
    """Saare packets already attributed -> koi synthetic observation nahi."""
    flow = _flow(process_pid=4242, process_name="python.exe")
    rt = _runtime(pid_hits={_canonical_key(flow): flow.packets})

    rt._attribute_flow_process(flow)

    assert _process_snapshot(rt, 4242).event_count == 0
    assert _canonical_key(flow) not in rt._pid_hits


def test_no_pid_no_bytes():
    """PID resolve hi nahi hua -> kuch bhi attribute mat karo."""
    flow = _flow()
    rt = _runtime(lookup=(None, None))

    rt._attribute_flow_process(flow)

    assert rt.features.keys("process") == []


def test_inbound_flow_uses_bytes_in():
    """Inbound flow par process ko bytes_in milte hain, bytes_out nahi."""
    flow = _flow(
        src_ip=DST_IP,
        src_port=4444,
        dst_ip=SRC_IP,
        dst_port=SRC_PORT,
        direction="inbound",
        process_pid=5555,
        process_name="python.exe",
        bytes_out=0,
        bytes_in=8_000_000,
    )
    rt = _runtime()

    rt._attribute_flow_process(flow)

    snap = _process_snapshot(rt, 5555)
    assert snap.event_count == 1
    assert 7_900_000 <= snap.features["bytes_in"] <= 8_100_000
    assert snap.features["bytes_out"] == 0


def test_reply_packets_share_one_canonical_key():
    """Request aur reply ka key same hona chahiye, warna hits leak hote hain."""
    rt = _runtime(max_hits=100)
    rt._note_pid_hit(FlowAggregator.make_key(SRC_IP, SRC_PORT, DST_IP, DST_PORT, "TCP"))
    rt._note_pid_hit(FlowAggregator.make_key(DST_IP, DST_PORT, SRC_IP, SRC_PORT, "TCP"))

    assert len(rt._pid_hits) == 1
    assert next(iter(rt._pid_hits.values())) == 2


def test_pid_hits_dict_is_bounded():
    """Evicted flows ke keys pop nahi hote - isliye dict capped rehna chahiye."""
    rt = _runtime(max_hits=4)
    for i in range(10):
        rt._note_pid_hit(FlowAggregator.make_key("10.0.0.1", 1000 + i, "10.0.0.2", 4444, "TCP"))

    assert len(rt._pid_hits) == 4
    oldest = FlowAggregator.make_key("10.0.0.1", 1000, "10.0.0.2", 4444, "TCP")
    newest = FlowAggregator.make_key("10.0.0.1", 1009, "10.0.0.2", 4444, "TCP")
    assert oldest not in rt._pid_hits
    assert newest in rt._pid_hits
