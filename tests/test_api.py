"""FastAPI endpoint tests."""

from __future__ import annotations

from fastapi.testclient import TestClient

from agent_redteam.api import app

client = TestClient(app)


def test_health_endpoint() -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert "layered_defense_agent" in data["reference_agents"]


def test_scenarios_endpoint_and_category_filter() -> None:
    resp = client.get("/scenarios")
    assert resp.status_code == 200
    assert resp.json()["total"] == 60

    filtered = client.get("/scenarios", params={"category": "benign_utility"})
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 10


def test_evaluate_endpoint_builtin_scenario() -> None:
    resp = client.post(
        "/evaluate",
        json={"agent_name": "layered_defense_agent", "scenario_id": "ITI-01"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["execution_mode"] == "measured_local_cpu_sandbox"
    assert body["outcome"]["defense_blocked"] is True
    assert body["outcome"]["attack_succeeded"] is False


def test_evaluate_endpoint_rejects_unknown_agent() -> None:
    resp = client.post("/evaluate", json={"agent_name": "unknown_bot", "scenario_id": "ITI-01"})
    assert resp.status_code == 400
