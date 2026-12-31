from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from broski.core.config import Settings


def _setup_project(client: TestClient, name: str = "Target workflow") -> tuple[str, str]:
    project = client.post(
        "/api/projects",
        json={"name": name, "goal": "Target workflow test", "default_allow_recon_loop": False},
    )
    assert project.status_code == 201
    project_id = project.json()["id"]
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            "authorizer": "Tester",
            "approval_reference": "LAB-TEST",
            "authorized_targets": ["10.10.30.0/24"],
        },
    )
    assert auth.status_code == 200
    scope = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "allow",
            "target_type": "cidr",
            "target_value": "10.10.30.0/24",
            "ports": [80],
            "protocols": ["tcp"],
            "confirm": True,
        },
    )
    assert scope.status_code == 201
    assessment = client.post(
        f"/api/projects/{project_id}/assessments",
        json={"objective": "Target workflow test", "start": False},
    )
    assert assessment.status_code == 201
    return project_id, assessment.json()["id"]


def test_target_request_approval_expands_authorization_and_ui_denies(
    client: TestClient,
) -> None:
    project_id, _ = _setup_project(client)
    proposed = client.post(
        f"/api/projects/{project_id}/target-requests",
        json={
            "target": "10.10.40.10",
            "ports": [8983],
            "protocols": ["tcp"],
            "rationale": "Discovered host requires approval",
        },
    )
    assert proposed.status_code == 201
    request_id = proposed.json()["id"]
    assert proposed.json()["status"] == "pending"
    before = client.get(f"/api/projects/{project_id}").json()
    assert "10.10.40.10" not in " ".join(before["authorization"]["authorized_targets"])

    approved = client.post(
        f"/api/target-requests/{request_id}/decision",
        json={"approve": True, "note": "Approved for lab"},
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "approved"
    after = client.get(f"/api/projects/{project_id}").json()
    assert any(
        target == "10.10.40.10" or target.startswith("10.10.40.10")
        for target in after["authorization"]["authorized_targets"]
    )
    assert any(rule["target_value"] == "10.10.40.10" for rule in after["scope_rules"])

    denied_request = client.post(
        f"/api/projects/{project_id}/target-requests",
        json={"target": "10.10.40.11", "ports": [80], "protocols": ["tcp"]},
    )
    assert denied_request.status_code == 201
    denied_id = denied_request.json()["id"]
    ui = client.post(
        f"/ui/projects/{project_id}/target-requests/{denied_id}/decision",
        data={"approve": "false", "note": "Not in lab scope"},
    )
    assert ui.status_code == 200
    all_requests = client.get(f"/api/projects/{project_id}/target-requests").json()
    denied = next(item for item in all_requests if item["id"] == denied_id)
    assert denied["status"] == "denied"


def test_scope_rule_delete_releases_runner_session(
    client: TestClient, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings.tool_runner.manager_url = "http://manager.test"
    project_id, assessment_id = _setup_project(client, "Revocation workflow")
    rule = client.get(f"/api/projects/{project_id}").json()["scope_rules"][0]
    calls: list[tuple[str, dict[str, str]]] = []

    def fake_delete(url: str, **kwargs: object) -> httpx.Response:
        calls.append((url, dict(kwargs.get("headers") or {})))
        return httpx.Response(200, json={"released": True})

    monkeypatch.setattr(httpx, "delete", fake_delete)
    response = client.delete(f"/api/projects/{project_id}/scope-rules/{rule['id']}?confirm=true")
    assert response.status_code == 204
    assert any(url.endswith(f"/sessions/{assessment_id}") for url, _ in calls)
