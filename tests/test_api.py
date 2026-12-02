from __future__ import annotations

import pytest

pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from netsentry.api.app import create_app  # noqa: E402


@pytest.fixture()
def client(workdir) -> TestClient:
    return TestClient(create_app(workdir, None))


def test_health_endpoint(client: TestClient) -> None:
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "api-only"
    assert "database" in body


def test_alerts_endpoint_empty(client: TestClient) -> None:
    response = client.get("/api/alerts")
    assert response.status_code == 200
    assert response.json()["alerts"] == []


def test_ack_missing_alert_404(client: TestClient) -> None:
    response = client.post("/api/alerts/99999/ack")
    assert response.status_code == 404


def test_forecast_and_action_placeholders(client: TestClient) -> None:
    forecasts = client.get("/api/forecasts").json()
    assert forecasts["enabled"] is False
    assert "thresholds" in forecasts

    actions = client.get("/api/actions").json()
    assert actions["enabled"] is False
    assert actions["mode"] == "monitor-only"


def test_dashboard_overview(client: TestClient) -> None:
    response = client.get("/api/dashboard/overview")
    assert response.status_code == 200
    body = response.json()
    assert "flow_stats" in body
    assert "alert_summary" in body
