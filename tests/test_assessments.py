from __future__ import annotations

import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from fastapi.testclient import TestClient

from broski.tools.worker import JobWorker


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"<html><head><title>Assessment Lab</title></head><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        return


@pytest.fixture
def http_lab() -> Iterator[int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        thread.join(timeout=2)


def _create_project(client: TestClient, name: str) -> str:
    response = client.post(
        "/api/projects",
        json={
            "name": name,
            "default_objective": "Default project objective",
            "goals": ["discover services", "validate findings"],
            "default_max_tasks": 9,
            "default_allow_recon_loop": False,
            "default_orchestration_mode": "autonomous",
        },
    )
    assert response.status_code == 201
    return response.json()["id"]


def _scope(client: TestClient, project_id: str, port: int) -> None:
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            "authorizer": "Jane Doe",
            "approval_reference": "ASSESS-1",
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
            "ports": [port],
            "protocols": ["tcp"],
            "confirm": True,
        },
    )
    assert rule.status_code == 201


def test_project_template_defaults_and_initial_assessment(
    client: TestClient,
) -> None:
    project_id = _create_project(client, "Template Lab")
    project = client.get(f"/api/projects/{project_id}").json()
    assert project["default_objective"] == "Default project objective"
    assert project["goals"] == ["discover services", "validate findings"]
    assert project["default_max_tasks"] == 9
    assert project["default_allow_recon_loop"] is False
    assessments = client.get(f"/api/projects/{project_id}/assessments").json()
    assert len(assessments) == 1
    initial = assessments[0]
    assert initial["run_number"] == 1
    assert initial["label"] == "Initial assessment"
    assert initial["status"] == "draft"
    assert initial["authorization_snapshot"] is None
    assert initial["scope_snapshot"] == []
    assert initial["goals_snapshot"] == ["discover services", "validate findings"]

    _scope(client, project_id, 8080)
    refreshed = client.get(f"/api/projects/{project_id}/assessments").json()[0]
    assert refreshed["authorization_snapshot"]["authorizer"] == "Jane Doe"
    assert len(refreshed["scope_snapshot"]) == 1
    assert refreshed["config_snapshot"]["authorization"]["approval_reference"] == "ASSESS-1"

    updated = client.patch(
        f"/api/projects/{project_id}",
        json={"default_objective": "Updated default", "goals": ["new goal"]},
    )
    assert updated.status_code == 200
    refreshed = client.get(f"/api/projects/{project_id}/assessments").json()[0]
    assert refreshed["config_snapshot"]["default_objective"] == "Updated default"
    assert refreshed["config_snapshot"]["goals"] == ["new goal"]


def test_assessment_snapshots_are_isolated_and_jobs_scoped(
    client: TestClient, worker: JobWorker, http_lab: int
) -> None:
    project_id = _create_project(client, "Isolation Lab")
    _scope(client, project_id, http_lab)

    first = client.post(
        f"/api/projects/{project_id}/assessments",
        json={"start": False, "objective": "First run", "label": "Alpha"},
    )
    assert first.status_code == 201
    first_data = first.json()
    assert first_data["run_number"] == 2
    second = client.post(
        f"/api/projects/{project_id}/assessments",
        json={"start": False, "objective": "Second run", "label": "Beta"},
    )
    assert second.status_code == 201
    second_data = second.json()
    first_id = first_data["id"]
    second_id = second_data["id"]
    assert second_data["run_number"] == 3

    # Template changes after First was created do not alter its snapshot.
    _scope(client, project_id, http_lab + 1) if False else None
    extra_rule = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "allow",
            "target_type": "ip",
            "target_value": "127.0.0.2",
            "ports": [80],
            "protocols": ["tcp"],
            "confirm": True,
        },
    )
    assert extra_rule.status_code == 201
    first_after = client.get(f"/api/assessments/{first_id}").json()
    assert len(first_after["scope_snapshot"]) == 1
    third = client.post(
        f"/api/projects/{project_id}/assessments",
        json={"start": False, "objective": "Third run"},
    )
    assert third.status_code == 201
    third_data = third.json()
    assert len(third_data["scope_snapshot"]) == 2

    # Submit a job in each assessment; each assessment only sees its own rows.
    j1 = client.post(
        f"/api/projects/{project_id}/jobs?assessment_id={first_id}",
        json={
            "method": "http_get",
            "target": "127.0.0.1",
            "port": http_lab,
            "protocol": "tcp",
        },
    )
    assert j1.status_code == 202
    j2 = client.post(
        f"/api/projects/{project_id}/jobs?assessment_id={second_id}",
        json={
            "method": "http_get",
            "target": "127.0.0.1",
            "port": http_lab,
            "protocol": "tcp",
        },
    )
    assert j2.status_code == 202
    while worker.run_once():
        pass

    first_jobs = client.get(f"/api/assessments/{first_id}/jobs").json()
    second_jobs = client.get(f"/api/assessments/{second_id}/jobs").json()
    assert [job["id"] for job in first_jobs] == [j1.json()["id"]]
    assert [job["id"] for job in second_jobs] == [j2.json()["id"]]
    first_evidence = client.get(f"/api/assessments/{first_id}/evidence").json()
    second_evidence = client.get(f"/api/assessments/{second_id}/evidence").json()
    assert len(first_evidence) == 1
    assert len(second_evidence) == 1
    assert first_evidence[0]["id"] != second_evidence[0]["id"]
    assert first_evidence[0]["job_id"] == j1.json()["id"]
    assert second_evidence[0]["job_id"] == j2.json()["id"]

    # The project-scoped compatibility route resolves the latest assessment (third).
    latest_jobs = client.get(f"/api/projects/{project_id}/jobs").json()
    assert latest_jobs == []
    third_jobs = client.get(f"/api/assessments/{third_data['id']}/jobs").json()
    assert third_jobs == []


def test_start_assessment_creates_plan_and_page(
    client: TestClient, worker: JobWorker, http_lab: int
) -> None:
    project_id = _create_project(client, "Start Assessment Lab")
    _scope(client, project_id, http_lab)
    started = client.post(
        f"/api/projects/{project_id}/assessments",
        json={
            "objective": "Run a fresh assessment",
            "label": "Fresh run",
            "start": True,
            "background": True,
            "max_tasks": 2,
        },
    )
    assert started.status_code == 201
    assessment = started.json()
    assert assessment["run_number"] == 2
    assert assessment["status"] == "queued"
    assert assessment["plan_id"]
    assert assessment["objective"] == "Run a fresh assessment"
    while worker.run_once():
        pass
    final = client.get(f"/api/assessments/{assessment['id']}").json()
    assert final["status"] == "completed"
    plans = client.get(f"/api/assessments/{assessment['id']}/plans").json()
    assert [plan["id"] for plan in plans] == [assessment["plan_id"]]
    summary = client.get(f"/api/assessments/{assessment['id']}/summary").json()
    assert summary["assessment_id"] == assessment["id"]
    page = client.get(f"/assessments/{assessment['id']}")
    assert page.status_code == 200
    assert f"Run #{assessment['run_number']}" in page.text
    assert "Fresh run" in page.text
    project_page = client.get(f"/projects/{project_id}")
    assert project_page.status_code == 200
    assert "Start new assessment" in project_page.text
    assert f"/assessments/{assessment['id']}" in project_page.text

    ui_started = client.post(
        f"/ui/projects/{project_id}/assessments",
        data={
            "objective": "Started from UI",
            "label": "UI run",
            "max_tasks": "2",
            "background": "true",
        },
        follow_redirects=False,
    )
    assert ui_started.status_code == 303
    assert ui_started.headers["location"].startswith("/assessments/")
    ui_id = ui_started.headers["location"].rsplit("/", 1)[-1]
    while worker.run_once():
        pass
    ui_assessment = client.get(f"/api/assessments/{ui_id}").json()
    assert ui_assessment["objective"] == "Started from UI"
    assert ui_assessment["status"] in ("queued", "completed")
    assert client.get(f"/assessments/{ui_id}").status_code == 200
