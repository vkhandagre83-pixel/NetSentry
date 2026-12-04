"""NetSentry runtime: capture -> parse -> correlate -> features -> detect -> store.

Yeh module saare components ko threads mein jodta hai aur CLI provide karta hai:

    python run_netsentry.py run          # capture + detection + API
    python run_netsentry.py api          # sirf REST API (DB padhta hai)
    python run_netsentry.py replay --pcap file.pcap
    python run_netsentry.py doctor       # environment check
    python run_netsentry.py init-db
    python run_netsentry.py interfaces
    python run_netsentry.py evaluate     # Phase 4 acceptance report
"""

from __future__ import annotations

import argparse
import os
from collections import OrderedDict
import platform
import socket
import sys
import threading
import time
from pathlib import Path

from .api.app import create_app
from .capture.capture_health import CaptureHealth
from .capture.flow_aggregator import FlowAggregator
from .capture.packet_parser import PacketParser
from .capture.queue_manager import BoundedQueue
from .capture.sniffer import Sniffer, list_interfaces, resolve_interface
from .correlation.event_normalizer import Observation, normalize_packet
from .correlation.sequence_builder import SequenceBuilder, event_label
from .database import configure, init_db
from .detection.anomaly_detector import AnomalyDetector
from .detection.detection_service import DetectionService
from .detection.rule_engine import RuleEngine
from .features.baseline_features import BaselineTracker
from .features.feature_engine import FeatureEngine
from .forecasting.forecast_service import ForecastService
from .host.host_event_builder import build_host_samples
from .host.process_collector import ProcessCollector
from .host.resource_collector import ResourceCollector
from .host.socket_collector import SocketCollector
from .logging_setup import get_logger, setup_logging
from .prevention.service import PreventionService
from .risk.risk_engine import RiskEngine
from .risk.severity_engine import SeverityEngine
from .schemas import AlertDraft, PacketRecord
from .settings import Settings, load_settings
from .storage.alert_repository import AlertRepository
from .storage.event_repository import EventRepository
from .utils import now_ts

log = get_logger("runtime")


# --------------------------------------------------------------------------- #
# state exposed to the API
# --------------------------------------------------------------------------- #
class RuntimeState:
    """Live runtime handles jo FastAPI ko diye jaate hain."""

    def __init__(
        self,
        settings: Settings,
        health: CaptureHealth,
        queue: BoundedQueue,
        features: FeatureEngine,
        detection: DetectionService,
        rules: RuleEngine,
        sockets: SocketCollector,
        forecasts: ForecastService | None = None,
        prevention: PreventionService | None = None,
    ) -> None:
        self.settings = settings
        self.health = health
        self.queue = queue
        self.features = features
        self.detection = detection
        self.rules = rules
        self.sockets = sockets
        self.forecasts = forecasts
        self.prevention = prevention


# --------------------------------------------------------------------------- #
# runtime
# --------------------------------------------------------------------------- #
class NetSentryRuntime:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or load_settings()
        self.log = setup_logging(self.settings.paths.log_file)
        configure(self.settings.paths.database)
        init_db(self.settings.paths.database)

        self.health = CaptureHealth()
        self.health.mode = self.settings.mode
        self.queue = BoundedQueue(self.settings.runtime.queue_maxsize)
        self.parser = PacketParser(self.settings.capture)
        self.flow_agg = FlowAggregator(
            idle_timeout_seconds=self.settings.capture.flow_idle_timeout_seconds,
            max_duration_seconds=self.settings.capture.flow_max_duration_seconds,
            max_flows=self.settings.capture.max_flows_in_memory,
        )
        self.sockets = SocketCollector(self.settings.runtime.socket_refresh_seconds)
        # flow-key (canonical) -> kitne packets ko per-packet PID mila (flow-close
        # backfill ke liye). Bounded: evict hue flows close par nahi aate, isliye
        # unke keys kabhi pop nahi hote - OrderedDict cap unhe bahar nikaal deta hai.
        self._pid_hits: OrderedDict[tuple, int] = OrderedDict()
        self._pid_hits_max = max(1000, int(self.settings.capture.max_flows_in_memory))
        self.baseline = BaselineTracker(self.settings.paths.baseline_dir / "destination_baseline.json")
        self.features = FeatureEngine(
            max_window_seconds=self.settings.runtime.feature_window_max_seconds,
            baseline=self.baseline,
        )
        self.sequences = SequenceBuilder(20)
        self.rules = RuleEngine(
            self.settings.rules_config, self.settings.runtime.alert_cooldown_seconds
        )
        self.anomaly = AnomalyDetector(self.settings.anomaly, self.settings.paths.models_dir)
        self.risk = RiskEngine(self.settings.risk)
        self.severity = SeverityEngine(self.settings.risk)
        self.forecasts = ForecastService(self.settings, self.features, self.sequences)
        self.prevention = PreventionService(self.settings)
        self.detection = DetectionService(
            self.features,
            self.rules,
            self.anomaly,
            self.risk,
            self.severity,
            on_alert=self._persist_alerts,
            forecast_lookup=self.forecasts.active_probabilities,
        )
        self.events = EventRepository()
        self.alerts = AlertRepository()
        self.processes = ProcessCollector()
        self.resources = ResourceCollector()
        self.sniffer = Sniffer(self.settings.capture, self._enqueue, self.health)
        self._iface_name = self.sniffer.iface.name if self.sniffer.iface else ""
        self.state = RuntimeState(
            self.settings,
            self.health,
            self.queue,
            self.features,
            self.detection,
            self.rules,
            self.sockets,
            self.forecasts,
            self.prevention,
        )

        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._api_server = None
        self._api_thread: threading.Thread | None = None
        self._last_maintenance = 0.0
        self.started_at = now_ts()

    # ------------------------------------------------------------- lifecycle --
    def start(self, start_capture: bool = True) -> None:
        self.log.info(
            "%s v%s start - mode=%s interface=%s",
            self.settings.name,
            self.settings.version,
            self.settings.mode,
            self.sniffer.iface.label() if self.sniffer.iface else "none",
        )
        self.log.info("Rules: %d | DB: %s", len(self.rules.rules), self.settings.paths.database)

        self.sockets.start()
        self._spawn("processor", self._processor_loop)
        self._spawn("detector", self._detector_loop)
        self._spawn("host", self._host_loop)
        self._spawn("health", self._health_loop)
        if self.forecasts.ready:
            self._spawn("forecast", self._forecast_loop)
        self._spawn("prevention", self._prevention_loop)
        if self.settings.api.enable:
            self._start_api()
        if start_capture:
            self._spawn("capture", self.sniffer.run)

    def _spawn(self, name: str, target) -> None:
        thread = threading.Thread(target=target, name=f"netsentry-{name}", daemon=True)
        thread.start()
        self._threads.append(thread)

    def stop(self) -> None:
        if self._stop.is_set():
            return
        self.log.info("Shutdown shuru...")
        self._stop.set()
        self.sniffer.stop()
        # Socket sampler apni thread chalata hai (self._threads me nahi hai), isliye
        # ise alag se rokrna padta hai - warna shutdown/replay ke baad bhi psutil
        # polling chalti rehti hai.
        self.sockets.stop()
        self.queue.close()

        if self._api_server is not None:
            self._api_server.should_exit = True

        for thread in self._threads:
            thread.join(timeout=5.0)

        try:
            pending = self.flow_agg.drain()
            if pending:
                self.events.add_flows(pending)
                self.health.record_flow(len(pending))
        except Exception as exc:  # pragma: no cover
            self.log.debug("final flow flush fail: %s", exc)

        self.baseline.save()
        self.anomaly.save()
        snapshot = self.health.snapshot()
        self.log.info(
            "Shutdown complete - packets=%s flows=%s alerts=%s dropped=%s",
            snapshot["packets_seen"],
            snapshot["flows_seen"],
            snapshot["alerts_raised"],
            snapshot["queue_dropped"],
        )

    def run_forever(self) -> None:
        self.start()
        try:
            while not self._stop.is_set():
                time.sleep(0.5)
        except KeyboardInterrupt:
            self.log.info("Ctrl+C mila")
        finally:
            self.stop()

    # ---------------------------------------------------------------- api ---
    def _start_api(self) -> None:
        import uvicorn

        app = create_app(self.settings, self.state)
        config = uvicorn.Config(
            app,
            host=self.settings.api.host,
            port=self.settings.api.port,
            log_level="warning",
            access_log=False,
        )
        self._api_server = uvicorn.Server(config)
        self._api_thread = threading.Thread(
            target=self._api_server.run, name="netsentry-api", daemon=True
        )
        self._api_thread.start()
        self.log.info("API: http://%s:%s/docs", self.settings.api.host, self.settings.api.port)

    # ------------------------------------------------------------- pipeline --
    def _enqueue(self, packet, iface_name: str = "") -> None:
        if not self.queue.put(packet):
            self.health.record_drop()

    def _processor_loop(self) -> None:
        while not self._stop.is_set():
            batch = self.queue.get_batch(max_items=500, timeout=0.5)
            for item in batch:
                if item is None:
                    return
                try:
                    self._process_item(item)
                except Exception as exc:  # pragma: no cover
                    self.health.record_error(f"process: {exc}")
                    self.log.debug("process item fail: %s", exc)

            try:
                closed = self.flow_agg.sweep()
                if closed:
                    self._flush_flows(closed)
            except Exception as exc:  # pragma: no cover
                self.log.debug("flow sweep fail: %s", exc)

    def _process_item(self, item) -> None:
        if isinstance(item, PacketRecord):
            record = item
        else:
            record = self.parser.parse(item, self._iface_name)
        if record is None:
            return

        if record.process_pid is None:
            pid, name = self.sockets.lookup_or_refresh(
                record.src_ip,
                record.src_port,
                record.dst_ip,
                record.dst_port,
                record.protocol,
                # outbound flow ko local listener se match mat karo (galat PID)
                allow_listen_fallback=(record.direction != "outbound"),
            )
            if pid is not None:
                record.process_pid = pid
                record.process_name = name

        if record.process_pid is not None:
            self._note_pid_hit(
                FlowAggregator.make_key(
                    record.src_ip,
                    record.src_port,
                    record.dst_ip,
                    record.dst_port,
                    record.protocol,
                )
            )

        self.health.record_packet(record.length)
        observation = normalize_packet(record)
        self.features.ingest(observation)
        self.sequences.record("source_ip", observation.src_ip, observation.ts, event_label(observation))

        closed = self.flow_agg.add(record)
        if closed:
            self._flush_flows(closed)

    def _note_pid_hit(self, key: tuple) -> None:
        """Per-flow PID hit count bounded rakho (evicted flows close par nahi aate)."""
        self._pid_hits[key] = self._pid_hits.get(key, 0) + 1
        self._pid_hits.move_to_end(key)
        while len(self._pid_hits) > self._pid_hits_max:
            self._pid_hits.popitem(last=False)

    def _flush_flows(self, flows) -> None:
        if not flows:
            return
        for flow in flows:
            try:
                self._attribute_flow_process(flow)
            except Exception as exc:  # pragma: no cover
                self.log.debug("flow process attribution fail: %s", exc)
        written = self.events.add_flows(flows)
        self.health.record_flow(written or len(flows))

    def _attribute_flow_process(self, flow) -> None:
        """Flow close hone par pending process-entity bytes us process ko de do.

        Sub-second connections (8 MB burst ~0.3s) me per-packet socket lookup race
        kar jaati hai: connection psutil table me aane se pehle hi band ho jaata hai,
        isliye packets bina PID ke ingest hote hain aur `NS-EXFIL-001` (process
        entity) ke bytes 5 MB tak nahi pahunchte. Yahan flow ke bytes ka ek
        synthetic observation bana kar process entity me daal dete hain - sirf tab
        jab per-packet attribution adhoori rahi ho.
        """
        key = FlowAggregator.make_key(
            flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port, flow.protocol
        )
        hits = self._pid_hits.pop(key, 0)

        if flow.process_pid is None:
            pid, name = self.sockets.lookup(
                flow.src_ip,
                flow.src_port,
                flow.dst_ip,
                flow.dst_port,
                flow.protocol,
                allow_listen_fallback=(flow.direction != "outbound"),
            )
            if pid is not None:
                flow.process_pid = pid
                flow.process_name = name
        if flow.process_pid is None:
            return

        outbound = flow.direction != "inbound"
        total_bytes = int(flow.bytes_out if outbound else flow.bytes_in)
        if total_bytes <= 0:
            return

        # Per-packet attribution jitne packets ko mili, utne bytes already gin chuke
        # hain; sirf bacha hua hissa top-up karo (partial coverage par bhi total
        # flow bytes ke barabar rahe).
        covered = max(0, min(int(hits), int(flow.packets)))
        missing_fraction = 1.0 - (covered / float(max(1, int(flow.packets))))
        length = int(total_bytes * missing_fraction)
        if length < 1024:  # 1 KB se kam top-up noise hai
            return

        self.features.ingest_process(
            Observation(
                ts=float(flow.ts_end),
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                src_port=int(flow.src_port),
                dst_port=int(flow.dst_port),
                proto=flow.protocol,
                length=length,
                direction="outbound" if outbound else "inbound",
                flags="",
                dns_qname=flow.dns_qname,
                pid=int(flow.process_pid),
                process_name=flow.process_name,
                is_syn=False,
                is_ack=False,
                is_rst=False,
                is_fin=False,
                is_auth_port=False,
                is_admin_port=False,
            )
        )

    # -------------------------------------------------------------- detection --
    def _detector_loop(self) -> None:
        interval = self.settings.runtime.evaluation_interval_seconds
        while not self._stop.wait(interval):
            try:
                self.detection.tick()
                self.anomaly.maybe_fit()
                self._maintenance()
            except Exception as exc:  # pragma: no cover
                self.health.record_error(f"detection: {exc}")
                self.log.exception("detection tick fail: %s", exc)

    def _persist_alerts(self, drafts: list[AlertDraft]) -> None:
        ids = self.alerts.add_alerts(drafts)
        self.health.record_alert(len(drafts))
        # DB write partial fail ho sakta hai (kuch ids return hote hain), isliye
        # ids ko pad karke strict zip chalate hain - warna alert log aur row mismatch ho.
        padded = list(ids) + [None] * (len(drafts) - len(ids))
        for draft, alert_id in zip(drafts, padded, strict=True):
            self.log.warning(
                "ALERT #%s [%s] risk=%.1f %s -> %s",
                alert_id,
                draft.severity.upper(),
                draft.risk_score,
                draft.rule_id,
                draft.title,
            )

    def _maintenance(self) -> None:
        now = now_ts()
        if now - self._last_maintenance < 30:
            return
        self._last_maintenance = now
        self.features.prune()
        self.sequences.prune(now - 600)
        self.baseline.save()
        removed = self.events.purge_old(self.settings.privacy.evidence_retention_days)
        if removed:
            self.log.info("Retention purge: %d purane rows hatae", removed)

    # ------------------------------------------------------------------ host --
    def _host_loop(self) -> None:
        interval = self.settings.runtime.host_sample_interval_seconds
        while not self._stop.wait(interval):
            try:
                samples = self.processes.sample(self.sockets.connection_counts)
                rows = build_host_samples(samples, min_cpu=0.5)
                if rows:
                    self.events.add_host_samples(rows)
            except Exception as exc:  # pragma: no cover
                self.log.debug("host sample fail: %s", exc)

    # -------------------------------------------------------------- forecast --
    def _forecast_loop(self) -> None:
        interval = self.forecasts.interval_seconds
        # pehle thoda data aane do, phir pehla prediction
        if self._stop.wait(min(10.0, interval)):
            return
        while not self._stop.is_set():
            try:
                result = self.forecasts.tick()
                if result.get("primary_risk"):
                    primary = result["primary_risk"]
                    self.log.info(
                        "Forecast: primary risk %s on %s (P=%.2f, priority=%.1f)",
                        primary["risk_class"],
                        primary["entity_key"],
                        primary["probability"],
                        primary["priority"],
                    )
            except Exception as exc:  # pragma: no cover
                self.log.exception("forecast tick fail: %s", exc)
            if self._stop.wait(interval):
                return

    # ------------------------------------------------------------- prevention --
    def _prevention_loop(self) -> None:
        """Active forecasts -> proposals, aur TTL-expired actions ka auto-rollback."""
        interval = 30.0
        if self._stop.wait(5.0):
            return
        while not self._stop.is_set():
            try:
                if self.prevention.enabled:
                    created = self.prevention.tick(self.forecasts.result())
                    for row in created:
                        self.log.warning(
                            "Prevention proposal #%s: %s on %s (tier=%s) - approval pending",
                            row.get("id"),
                            row.get("action"),
                            row.get("entity_key"),
                            row.get("tier"),
                        )
                upkeep = self.prevention.maintain()
                if upkeep["stale_recovered"]:
                    self.log.warning(
                        "%d stale in-flight action(s) timeout par resolve hue",
                        upkeep["stale_recovered"],
                    )
                if upkeep["rolled_back"]:
                    self.log.info("%d action(s) TTL par auto-rolled back", upkeep["rolled_back"])
            except Exception as exc:  # pragma: no cover
                self.log.exception("prevention loop fail: %s", exc)
            if self._stop.wait(interval):
                return

    # ---------------------------------------------------------------- health --
    def _health_loop(self) -> None:
        interval = self.settings.runtime.health_interval_seconds
        while not self._stop.wait(interval):
            try:
                snapshot = self.health.snapshot()
                resources = self.resources.snapshot()
                payload = {
                    "ts": now_ts(),
                    "mode": self.settings.mode,
                    "interface": snapshot.get("interface", ""),
                    "packets_seen": snapshot["packets_seen"],
                    "flows_seen": snapshot["flows_seen"],
                    "alerts_raised": snapshot["alerts_raised"],
                    "queue_depth": self.queue.depth,
                    "queue_dropped": snapshot["queue_dropped"],
                    "capture_errors": snapshot["capture_errors"],
                    "packets_per_second": snapshot["packets_per_second"],
                    "cpu_percent": resources.get("cpu_percent", 0.0),
                    "memory_percent": resources.get("memory_percent", 0.0),
                }
                self.events.add_health_snapshot(payload)
            except Exception as exc:  # pragma: no cover
                self.log.debug("health loop fail: %s", exc)

    # ---------------------------------------------------------------- replay --
    def replay(self, pcap_path: str | Path) -> None:
        self.run_forever_replay(pcap_path)

    def run_forever_replay(self, pcap_path: str | Path) -> None:
        self.log.info("Replay mode: %s", pcap_path)
        self.sockets.start()
        self._spawn("processor", self._processor_loop)
        self._spawn("detector", self._detector_loop)
        if self.settings.api.enable:
            self._start_api()
        try:
            processed = self.sniffer.run_replay(pcap_path, self.parser)
            self.log.info("Replay packets processed: %d", processed)
            self._stop.wait(2.0)
        finally:
            self.stop()


# --------------------------------------------------------------------------- #
# doctor
# --------------------------------------------------------------------------- #
def _check(is_ok: bool, label: str, detail: str = "") -> tuple[bool, str, str]:
    return is_ok, label, detail


def run_doctor(settings: Settings | None = None) -> int:
    """Environment ko verify karo - capture, permissions, deps, DB, port."""
    settings = settings or load_settings()
    setup_logging(None, "WARNING")
    checks: list[tuple[bool, str, str]] = []

    py = sys.version_info
    checks.append(_check(py >= (3, 10), "Python >= 3.10", f"{platform.python_version()} ({sys.executable})"))

    deps = [
        ("scapy", "scapy"),
        ("psutil", "psutil"),
        ("sqlalchemy", "SQLAlchemy"),
        ("fastapi", "FastAPI"),
        ("uvicorn", "uvicorn"),
        ("yaml", "PyYAML"),
        ("sklearn", "scikit-learn"),
        ("numpy", "numpy"),
        ("pandas", "pandas"),
        ("streamlit", "streamlit"),
        ("httpx", "httpx"),
    ]
    missing = []
    for module, label in deps:
        try:
            __import__(module)
        except Exception:
            missing.append(label)
    checks.append(_check(not missing, "Python dependencies", "sab installed" if not missing else f"missing: {', '.join(missing)}"))

    if platform.system() == "Windows":
        wpcap = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "wpcap.dll"
        checks.append(_check(wpcap.exists(), "Npcap driver (wpcap.dll)", str(wpcap)))
    else:
        checks.append(_check(True, "libpcap", "Windows-specific check skip"))

    is_admin = False
    if platform.system() == "Windows":
        try:
            import ctypes

            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            is_admin = False
    else:
        is_admin = os.geteuid() == 0 if hasattr(os, "geteuid") else False
    checks.append(
        _check(
            True,
            "Administrator rights",
            "yes (full socket/prevention visibility)" if is_admin
            else "no - capture chal sakti hai, lekin process correlation aur prevention limited rahenge",
        )
    )

    try:
        interfaces = list_interfaces()
        selected = resolve_interface(settings.capture)
        listing = "; ".join(iface.label() for iface in interfaces if iface.ips) or "koi IP wali interface nahi"
        checks.append(_check(selected is not None, "Capture interface", f"selected={selected.label() if selected else 'NONE'} | available: {listing}"))
    except Exception as exc:
        checks.append(_check(False, "Capture interface", f"error: {exc}"))

    try:
        settings.paths.ensure()
        probe = settings.paths.data_dir / ".write_test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        checks.append(_check(True, "Data directory writable", str(settings.paths.data_dir)))
    except Exception as exc:
        checks.append(_check(False, "Data directory writable", str(exc)))

    try:
        init_db(settings.paths.database)
        checks.append(_check(True, "Database schema", str(settings.paths.database)))
    except Exception as exc:
        checks.append(_check(False, "Database schema", str(exc)))

    engine = RuleEngine(settings.rules_config)
    checks.append(
        _check(len(engine.rules) > 0, "Detection rules", f"{len(engine.rules)} rules loaded")
    )

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.4)
            free = sock.connect_ex((settings.api.host, settings.api.port)) != 0
        checks.append(
            _check(free, "API port", f"{settings.api.host}:{settings.api.port} " + ("free" if free else "already in use"))
        )
    except Exception as exc:
        checks.append(_check(False, "API port", str(exc)))

    warnings = [c for c in checks if "prevention limited" in c[2]]
    width = max(len(c[1]) for c in checks) + 2

    print("\n" + "=" * 78)
    print(" NetSentry doctor - environment check")
    print("=" * 78)
    for ok, label, detail in checks:
        mark = "OK  " if ok else "FAIL"
        print(f" [{mark}] {label.ljust(width)} {detail}")
    print("=" * 78)
    failed = [c for c in checks if not c[0]]
    print(f" {len(checks) - len(failed)}/{len(checks)} checks pass")
    if warnings:
        print(" Note: admin rights ke bina live capture + detection chalega, par firewall")
        print("       actions (Phase 3) aur kuch socket attribution limited honge.")
    print("=" * 78 + "\n")
    return 0 if not failed else 1


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netsentry",
        description="NetSentry - local network telemetry, detection aur monitoring lab",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("api", help="sirf REST API start karo (DB read)")
    sub.add_parser("doctor", help="environment check")
    sub.add_parser("init-db", help="database schema banao")
    sub.add_parser("interfaces", help="capture interfaces list karo")
    sub.add_parser("rules", help="loaded detection rules dikhao")

    replay = sub.add_parser("replay", help="pcap file replay karo")
    replay.add_argument("--pcap", required=True, help="pcap/pcapng file ka path")
    replay.add_argument("--speed", type=float, default=0.0, help="0=fast, 1=real-time, 4=4x")

    run = sub.add_parser("run", help="capture + detection + API start karo")
    run.add_argument("--no-api", action="store_true", help="API disable karo")

    evaluate = sub.add_parser(
        "evaluate",
        help="acceptance report: labelled pcaps ko asli pipeline se score karo (Phase 4)",
    )
    evaluate.add_argument(
        "--dir", default=None, help="labelled runs ka directory (default: data/attack_runs)"
    )
    evaluate.add_argument(
        "--scenario", action="append", help="sirf yeh scenario(s) evaluate karo (repeatable)"
    )
    evaluate.add_argument(
        "--limit", type=int, default=None, help="per-scenario kitne runs lein (default: sab)"
    )
    evaluate.add_argument("--pcap", default=None, help="ek ad-hoc pcap (--label ke saath)")
    evaluate.add_argument("--label", default="adhoc", help="--pcap ke saath scenario label")
    evaluate.add_argument(
        "--out", default=None, help="Markdown report path (JSON usi naam se likhega)"
    )
    evaluate.add_argument(
        "--speed",
        type=float,
        default=0.0,
        help="0=as-fast (rate compress), 1.0=original rate (faithful, slow)",
    )
    evaluate.add_argument("--json", action="store_true", help="JSON summary stdout par")
    evaluate.add_argument("--config", default=None, help="alternate evaluation.yaml path")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    command = args.command or "run"

    settings = load_settings()

    if command == "doctor":
        return run_doctor(settings)

    if command == "init-db":
        setup_logging(settings.paths.log_file)
        init_db(settings.paths.database)
        print(f"Database ready: {settings.paths.database}")
        return 0

    if command == "interfaces":
        setup_logging(None, "WARNING")
        selected = resolve_interface(settings.capture)
        print("\nAvailable capture interfaces:")
        for iface in list_interfaces():
            marker = "->" if selected and iface.name == selected.name else "  "
            print(f" {marker} {iface.label():<45} {iface.description}")
        print(f"\nSelected: {selected.label() if selected else 'NONE'}")
        print("Tip: config/capture.yaml mein ip_hint ya interface set karo.\n")
        return 0

    if command == "rules":
        setup_logging(None, "WARNING")
        engine = RuleEngine(settings.rules_config)
        print(f"\n{len(engine.rules)} rules loaded from config/detection_rules.yaml\n")
        for rule in engine.rules:
            print(
                f" {rule['id']:<14} {rule['entity']:<14} {rule['window_seconds']:>4}s  "
                f"{rule.get('severity_hint', 'medium'):<9} {rule['name']}"
            )
        print()
        return 0

    if command == "evaluate":
        from .evaluation import cli as evaluation_cli

        return evaluation_cli.run(args, settings)

    if command == "api":
        import uvicorn

        setup_logging(settings.paths.log_file)
        init_db(settings.paths.database)
        app = create_app(settings, state=None)
        uvicorn.run(app, host=settings.api.host, port=settings.api.port, log_level="info")
        return 0

    if command == "replay":
        runtime = NetSentryRuntime(settings)
        runtime.settings.capture.replay_speed = getattr(args, "speed", 0.0)
        runtime.run_forever_replay(args.pcap)
        return 0

    # default: run
    if getattr(args, "no_api", False):
        settings.api.enable = False
    runtime = NetSentryRuntime(settings)
    try:
        runtime.run_forever()
    except Exception as exc:  # pragma: no cover
        log.exception("Runtime fail: %s", exc)
        return 1
    return 0


def cli_entry() -> None:
    raise SystemExit(main())
