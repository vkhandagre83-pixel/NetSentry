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


def test_forecast_and_action_status(client: TestClient) -> None:
    forecasts = client.get("/api/forecasts").json()
    assert forecasts["enabled"] is False
    assert "thresholds" in forecasts

    actions = client.get("/api/actions").json()
    assert actions["enabled"] is False
    assert actions["mode"] == "monitor-only"
    assert actions["phase"] == 3
    assert actions["dry_run"] is True
    assert actions["pending_approvals"] == []


def test_action_policy_endpoint(client: TestClient) -> None:
    policy = client.get("/api/actions/policy").json()
    assert policy["mode"] == "monitor-only"
    assert policy["enabled"] is False
    assert "port_scanning" in policy["thresholds"]
    assert policy["actions"]["process_terminate"]["reversible"] is False


def test_action_api_missing_id_404(client: TestClient) -> None:
    assert client.get("/api/actions/424242").status_code == 404
    assert client.post("/api/actions/424242/approve", json={}).status_code == 404


def test_action_api_proposal_approval_rollback(workdir) -> None:
    workdir.mode = "soft-prevention"
    client = TestClient(create_app(workdir, None))

    response = client.post(
        "/api/actions/propose",
        json={
            "entity_type": "source_ip",
            "entity_key": "203.0.113.9",
            "risk_class": "port_scanning",
            "probability": 0.75,
            "signals": 2,
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["created"] is True
    action = body["action"]
    assert action["state"] == "pending_approval"

    assert client.get("/api/actions").json()["summary"]["pending"] == 1

    approved = client.post(f"/api/actions/{action['id']}/approve", json={"actor": "pytest"})
    assert approved.status_code == 200
    assert approved.json()["action"]["state"] == "simulated"

    rolled = client.post(f"/api/actions/{action['id']}/rollback", json={"actor": "pytest"})
    assert rolled.status_code == 200
    assert rolled.json()["action"]["state"] == "rolled_back"


def test_token_auth_when_configured(workdir) -> None:
    workdir.api.token = "s3cret-token-123456"
    client = TestClient(create_app(workdir, None))

    # Health stays public (docker healthcheck), everything else is protected.
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/alerts").status_code == 401
    assert client.get("/api/alerts", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.post("/api/actions/424242/approve", json={}).status_code == 401

    ok = client.get("/api/alerts", headers={"Authorization": "Bearer s3cret-token-123456"})
    assert ok.status_code == 200


def test_dashboard_client_sends_token(monkeypatch) -> None:
    from netsentry.dashboard import api_client

    monkeypatch.setenv("NETSENTRY_API_TOKEN", "abc123")
    assert api_client._headers() == {"Authorization": "Bearer abc123"}

    monkeypatch.delenv("NETSENTRY_API_TOKEN")
    assert api_client._headers() == {}


def test_dashboard_overview(client: TestClient) -> None:
    response = client.get("/api/dashboard/overview")
    assert response.status_code == 200
    body = response.json()
    assert "flow_stats" in body
    assert "alert_summary" in body
