from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient


def _create_project(client: TestClient, name: str) -> str:
    response = client.post(
        "/api/projects",
        json={
            "name": name,
            "default_recon_approval_policy": "consequential",
        },
    )
    assert response.status_code == 201
    project_id: str = response.json()["id"]
    return project_id


def test_plan_checkpoints_finalization_and_archive(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    project_id = _create_project(client, "Lifecycle Lab")
    created = client.post(
        f"/api/projects/{project_id}/plans", json={"max_tasks": 2}
    )
    assert created.status_code == 201
    plan = created.json()
    plan_id = plan["id"]
    assert plan["workflow_version"] == "1"
    assert plan["finalized_at"] is not None
    assert plan["archived_at"] is None
    checkpoints = client.get(f"/api/plans/{plan_id}/checkpoints").json()
    nodes = [checkpoint["node"] for checkpoint in checkpoints]
    assert "preflight" in nodes
    assert "cycle_started" in nodes
    assert "decision" in nodes
    assert "finalized" in nodes

    archived = client.post(
        f"/api/plans/{plan_id}/archive",
        headers={"X-Actor-Id": "archiver"},
    )
    assert archived.status_code == 200
    archived_body = archived.json()
    assert archived_body["archived_at"] is not None
    assert archived_body["archived_by"] == "archiver"
    checkpoints = client.get(f"/api/plans/{plan_id}/checkpoints").json()
    assert checkpoints[-1]["node"] == "archived"
    assert checkpoints[-1]["state"]["archived_by"] == "archiver"
    audit = client.get(f"/api/projects/{project_id}/audit").json()
    archived_events = [
        event for event in audit if event["action"] == "plan.archived"
    ]
    assert len(archived_events) == 1
    assert archived_events[0]["actor_id"] == "archiver"
    assert archived_events[0]["details"]["workflow_version"] == "1"

    page = client.get(f"/plans/{plan_id}")
    assert page.status_code == 200
    assert "Workflow checkpoints" in page.text
    assert "Archived" in page.text
    assert "archiver" in page.text

    queued = client.post(
        f"/api/projects/{project_id}/plans",
        json={"max_tasks": 1, "background": True},
    )
    assert queued.status_code == 201
    queued_id = queued.json()["id"]
    rejected = client.post(f"/api/plans/{queued_id}/archive")
    assert rejected.status_code == 409
    assert rejected.json()["code"] == "plan_not_archivable"
    assert len(client.get(f"/api/plans/{queued_id}/checkpoints").json()) == 1


def test_approval_records_include_action_and_requesting_agent(
    client: TestClient,
) -> None:
    project_id = _create_project(client, "Approval Metadata Lab")
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            "authorizer": "Jane Doe",
            "approval_reference": "APR-1",
            "authorized_targets": ["127.0.0.1/32"],
        },
    )
    assert auth.status_code == 200
    rule = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "allow",
            "target_type": "ip",
            "target_value": "127.0.0.1",
            "ports": [18080],
            "protocols": ["tcp"],
            "methods": ["vuln_scan"],
            "confirm": True,
        },
    )
    assert rule.status_code == 201
    submitted = client.post(
        f"/api/projects/{project_id}/jobs",
        json={
            "method": "vuln_scan",
            "target": "127.0.0.1",
            "port": 18080,
            "protocol": "tcp",
        },
        headers={"X-Actor-Id": "planner1"},
    )
    assert submitted.status_code == 202
    job = submitted.json()
    assert job["status"] == "pending_approval"
    approvals = client.get(f"/api/approvals?project_id={project_id}").json()
    assert len(approvals) == 1
    approval = approvals[0]
    assert approval["action"] == "vuln_scan"
    assert approval["requesting_agent"] == "planner1"
    assert approval["task_id"] is None
    assert job["approvals"][0]["action"] == "vuln_scan"
