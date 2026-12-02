from __future__ import annotations

import time

import pytest

from netsentry.correlation.event_normalizer import Observation
from netsentry.correlation.sequence_builder import SequenceBuilder
from netsentry.detection.detection_service import DetectionService
from netsentry.features.feature_engine import FeatureEngine
from netsentry.forecasting.forecast_service import ForecastService
from netsentry.schemas import FeatureSnapshot
from netsentry.settings import PROJECT_ROOT

MODELS_DIR = PROJECT_ROOT / "models"
HAS_MODELS = (MODELS_DIR / "horizon_risk_model.joblib").exists()


def syn_scan_observations(now: float, src: str = "192.168.56.50", ports: int = 60):
    observations = []
    for port in range(1, ports + 1):
        observations.append(
            Observation(
                ts=now - 5.0 + port * 0.01,
                src_ip=src,
                dst_ip="192.168.56.1",
                src_port=40000 + port,
                dst_port=port,
                proto="TCP",
                length=60,
                direction="inbound",
                flags="S",
                dns_qname=None,
                pid=None,
                process_name=None,
                is_syn=True,
                is_ack=False,
                is_rst=False,
                is_fin=False,
                is_auth_port=False,
                is_admin_port=False,
            )
        )
    return observations


@pytest.mark.skipif(not HAS_MODELS, reason="forecast models trained nahi hain")
def test_forecast_tick_flags_active_port_scanning(workdir) -> None:
    workdir.paths.models_dir = MODELS_DIR
    engine = FeatureEngine()
    sequences = SequenceBuilder(20)
    service = ForecastService(workdir, engine, sequences)
    assert service.ready is True

    now = time.time()
    for observation in syn_scan_observations(now):
        engine.ingest(observation)
        sequences.record("source_ip", observation.src_ip, observation.ts, "tcp_syn")

    result = service.tick(now=now, persist=False)

    assert result["enabled"] is True
    classes = {item["risk_class"] for item in result["active"] + result["watchlist"]}
    assert "port_scanning" in classes
    assert service.active_probabilities("192.168.56.50").get("port_scanning", 0.0) > 0.0
    assert service.status()["entities_scored"] >= 1


@pytest.mark.skipif(not HAS_MODELS, reason="forecast models trained nahi hain")
def test_benign_traffic_is_not_flagged(workdir) -> None:
    workdir.paths.models_dir = MODELS_DIR
    engine = FeatureEngine()
    sequences = SequenceBuilder(20)
    service = ForecastService(workdir, engine, sequences)

    now = time.time()
    # thoda normal HTTPS + DNS
    for index in range(12):
        for port, dport, proto in ((52000 + index, 443, "TCP"), (53535 + index, 53, "UDP")):
            observation = Observation(
                ts=now - 20 + index,
                src_ip="192.168.56.70",
                dst_ip="93.184.216.34",
                src_port=port,
                dst_port=dport,
                proto=proto,
                length=180,
                direction="outbound",
                flags="S",
                dns_qname=None,
                pid=None,
                process_name=None,
                is_syn=True,
                is_ack=False,
                is_rst=False,
                is_fin=False,
                is_auth_port=False,
                is_admin_port=False,
            )
            engine.ingest(observation)
            sequences.record("source_ip", observation.src_ip, observation.ts, "tcp_syn")

    result = service.tick(now=now, persist=False)
    active_classes = {item["risk_class"] for item in result["active"]}
    assert "port_scanning" not in active_classes


def test_detection_uses_active_forecast_probability() -> None:
    service = DetectionService.__new__(DetectionService)
    service.forecast_lookup = lambda entity_key: {"port_scanning": 0.82}

    class Hit:
        tags = ["port_scan", "reconnaissance"]

    snapshot = FeatureSnapshot("source_ip", "192.168.56.50", 10, {}, 30, 0.0)
    assert service._forecast_score(snapshot, Hit()) == pytest.approx(82.0)


def test_detection_ignores_forecast_for_other_entities() -> None:
    service = DetectionService.__new__(DetectionService)
    service.forecast_lookup = lambda entity_key: {"port_scanning": 0.82}

    class Hit:
        tags = ["port_scan"]

    snapshot = FeatureSnapshot("process", "4242", 10, {}, 30, 0.0)
    assert service._forecast_score(snapshot, Hit()) is None
