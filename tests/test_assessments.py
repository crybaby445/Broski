from __future__ import annotations

import re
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
            "description": "Default project description",
            "goal": "Default project goal",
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
    assert project["description"] == "Default project description"
    assert project["goal"] == "Default project goal"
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
    assert initial["goals_snapshot"] == ["Default project goal"]

    _scope(client, project_id, 8080)
    refreshed = client.get(f"/api/projects/{project_id}/assessments").json()[0]
    assert refreshed["authorization_snapshot"]["authorizer"] == "Jane Doe"
    assert len(refreshed["scope_snapshot"]) == 1
    assert refreshed["config_snapshot"]["authorization"]["approval_reference"] == "ASSESS-1"

    updated = client.patch(
        f"/api/projects/{project_id}",
        json={"description": "Updated description", "goal": "Updated goal"},
    )
    assert updated.status_code == 200
    refreshed = client.get(f"/api/projects/{project_id}/assessments").json()[0]
    assert refreshed["config_snapshot"]["description"] == "Updated description"
    assert refreshed["config_snapshot"]["goal"] == "Updated goal"
    assert refreshed["goals_snapshot"] == ["Updated goal"]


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


def test_project_preflight_api_and_target_url_helper() -> None:
    import tempfile
    from pathlib import Path

    from fastapi.testclient import TestClient

    from broski.api.app import create_app
    from broski.core.config import AppSettings, Settings, WorkerSettings

    tmp = Path(tempfile.mkdtemp())
    settings = Settings(
        app=AppSettings(
            data_dir=tmp / "data",
            database_url=f"sqlite+pysqlite:///{tmp / 't.db'}",
        ),
        worker=WorkerSettings(inline=False),
    )
    with TestClient(create_app(settings)) as client:
        ok = client.post(
            "/api/projects/preflight",
            json={
                "target_url": "http://10.10.1.13:8080/",
                "authorizer": "Jane Doe",
                "approval_reference": "ENG-1",
                "authorized_targets": ["10.10.1.13/32"],
                "exploitation_mode": "copilot",
            },
        )
        assert ok.status_code == 200
        body = ok.json()
        assert body["passed"] is True
        assert body["ready_to_start"] is True
        assert body["authorization"]["authorized_targets"] == ["10.10.1.13/32"]
        assert body["scope_rule"]["target_type"] == "ip"
        assert body["scope_rule"]["target_value"] == "10.10.1.13"
        assert body["scope_rule"]["ports"] == [8080]
        assert body["scope_rule"]["protocols"] == ["tcp"]

        mismatch = client.post(
            "/api/projects/preflight",
            json={
                "authorizer": "Jane Doe",
                "approval_reference": "ENG-1",
                "authorized_targets": ["10.10.1.0/24"],
                "target_type": "ip",
                "target_value": "10.10.2.5",
                "ports": [80],
                "protocols": ["tcp"],
            },
        )
        assert mismatch.status_code == 200
        assert mismatch.json()["passed"] is False
        assert mismatch.json()["errors"][0]["code"] == "authorization_target_mismatch"

        auto = client.post(
            "/api/projects/preflight",
            json={
                "authorizer": "Jane Doe",
                "approval_reference": "ENG-1",
                "authorized_targets": ["10.10.1.0/24"],
                "target_type": "ip",
                "target_value": "10.10.1.13",
                "ports": [80],
                "protocols": ["tcp"],
                "exploitation_mode": "auto",
                "exploitation_mode_confirm": False,
            },
        )
        assert auto.json()["passed"] is False
        assert auto.json()["errors"][0]["code"] == "confirmation_required"


def test_projects_catalog_rerun_button_starts_new_assessment(
    client: TestClient, http_lab: int
) -> None:
    project_id = _create_project(client, "Rerun Catalog Lab")
    _scope(client, project_id, http_lab)
    configured = client.post(
        f"/api/projects/{project_id}/assessments",
        json={
            "start": False,
            "objective": "Rerun the configured assessment",
            "label": "Configured run",
            "max_tasks": 5,
            "allow_recon_loop": False,
            "orchestration_mode": "standard",
            "exploitation_mode": "copilot",
            "llm_budget": {
                "max_calls": 17,
                "max_total_tokens": 70000,
                "phase_max_calls": {"research": 4},
            },
        },
    )
    assert configured.status_code == 201
    latest = configured.json()
    catalog = client.get("/projects")
    assert catalog.status_code == 200
    assert f'action="/ui/projects/{project_id}/assessments/rerun"' in catalog.text
    assert "Rerun assessment" in catalog.text

    rerun = client.post(
        f"/ui/projects/{project_id}/assessments/rerun",
        follow_redirects=False,
    )
    assert rerun.status_code == 303
    assert rerun.headers["location"].startswith("/assessments/")
    new_id = rerun.headers["location"].rsplit("/", 1)[-1]
    new_assessment = client.get(f"/api/assessments/{new_id}").json()
    assert new_assessment["run_number"] == latest["run_number"] + 1
    assert new_assessment["objective"] == latest["objective"]
    assert new_assessment["label"] == latest["label"]
    assert new_assessment["max_tasks"] == 5
    assert new_assessment["allow_recon_loop"] is False
    assert new_assessment["orchestration_mode"] == "standard"
    assert new_assessment["exploitation_mode"] == "copilot"
    assert new_assessment["llm_budget"] == latest["llm_budget"]
    assert new_assessment["status"] in ("queued", "completed")
    plans = client.get(f"/api/assessments/{new_id}/plans").json()
    assert len(plans) == 1


def test_ui_project_template_creation_save_and_start(
    client: TestClient, worker: JobWorker, http_lab: int
) -> None:
    catalog = client.get("/projects")
    assert catalog.status_code == 200
    assert "Project templates" in catalog.text
    assert "+ New project template" in catalog.text
    index = client.get("/projects/new")
    assert index.status_code == 200
    assert "Create project template" in index.text
    assert "Save &amp; start first assessment" in index.text
    assert 'id="target_url"' in index.text
    assert 'id="apply_target_url"' in index.text
    assert 'id="template_preflight"' in index.text
    assert "<legend>Target</legend>" in index.text
    assert "Approval reference" not in index.text
    assert "Authorization document" not in index.text
    assert 'name="approval_reference"' not in index.text
    assert 'name="authorization_document"' not in index.text
    assert 'id="authorizer"' in index.text
    assert 'id="authorized_targets"' in index.text
    assert 'id="url_helper_preview"' in index.text
    assert 'id="scope_summary_preview"' in index.text
    assert 'id="coverage_status"' in index.text
    assert 'id="scope_preflight"' in index.text
    assert 'id="scope_readiness"' in index.text
    assert "Methods (advanced)" in index.text
    assert "Scope limits (advanced)" in index.text
    assert "Excluded targets (advanced)" in index.text
    assert 'data-method-preset="passive"' in index.text
    assert 'data-method-preset="web"' in index.text
    assert 'data-method-preset="active"' in index.text
    assert 'id="method_search"' in index.text
    assert 'id="methods_select_visible"' in index.text
    assert 'id="methods_select_all"' in index.text
    assert 'id="methods_empty_state"' in index.text
    assert 'id="methods_all_warning"' in index.text
    assert "Approval-gated" in index.text

    saved = client.post(
        "/ui/projects",
        data={
            "name": "Template Save Lab",
            "client": "Acme",
            "description": "Assess web surface",
            "goal": "Enumerate services and validate findings",
            "default_max_tasks": "12",
            "default_allow_recon_loop": "true",
            "default_orchestration_mode": "autonomous",
            "exploitation_mode": "copilot",
            "authorizer": "Jane Doe",
            "approval_reference": "ENG-42",
            "authorized_targets": "127.0.0.1/32",
            "target_type": "ip",
            "target_value": "127.0.0.1",
            "ports": str(http_lab),
            "protocols": "tcp",
            "action": "save",
        },
        follow_redirects=False,
    )
    assert saved.status_code == 303
    assert saved.headers["location"].startswith("/projects/")
    project_id = saved.headers["location"].rsplit("/", 1)[-1]
    project = client.get(f"/api/projects/{project_id}").json()
    assert project["description"] == "Assess web surface"
    assert project["goal"] == "Enumerate services and validate findings"
    assert project["default_max_tasks"] == 12
    assert project["authorization"]["approval_reference"] == ""
    assert len(project["scope_rules"]) == 1
    assert project["scope_rules"][0]["ports"] == [http_lab]
    assessments = client.get(f"/api/projects/{project_id}/assessments").json()
    assert len(assessments) == 1
    assert assessments[0]["run_number"] == 1

    started = client.post(
        "/ui/projects",
        data={
            "name": "Template Start Lab",
            "description": "Starting context",
            "goal": "Start immediately",
            "target_url": f"http://127.0.0.1:{http_lab}/",
            "authorizer": "Jane Doe",
            "approval_reference": "ENG-43",
            "exploitation_mode": "copilot",
            "action": "start",
            "confirm": "true",
            "background": "true",
        },
        follow_redirects=False,
    )
    assert started.status_code == 303
    assert started.headers["location"].startswith("/assessments/")
    assessment_id = started.headers["location"].rsplit("/", 1)[-1]
    assessment = client.get(f"/api/assessments/{assessment_id}").json()
    assert assessment["run_number"] == 1
    assert assessment["objective"] == "Start immediately"
    assert assessment["goals_snapshot"] == ["Start immediately"]
    assert assessment["config_snapshot"]["description"] == "Starting context"
    assert assessment["config_snapshot"]["goal"] == "Start immediately"
    assert assessment["status"] == "queued"
    assert assessment["authorization_snapshot"]["approval_reference"] == ""
    assert assessment["scope_snapshot"][0]["ports"] == [http_lab]
    assert assessment["max_tasks"] == 12
    assert assessment["exploitation_mode"] == "copilot"
    while worker.run_once():
        pass
    final = client.get(f"/api/assessments/{assessment_id}").json()
    assert final["status"] in ("completed", "failed")


def test_ui_project_template_start_preflight_errors(client: TestClient) -> None:
    before = len(client.get("/api/projects").json())
    missing_confirm = client.post(
        "/ui/projects",
        data={
            "name": "Should Not Create 1",
            "goal": "Assess the configured target safely.",
            "authorizer": "Jane Doe",
            "approval_reference": "ENG-1",
            "authorized_targets": "10.10.1.13/32",
            "target_type": "ip",
            "target_value": "10.10.1.13",
            "ports": "8080",
            "protocols": "tcp",
            "action": "start",
        },
    )
    assert missing_confirm.status_code in (400, 422)
    mismatch = client.post(
        "/ui/projects",
        data={
            "name": "Should Not Create 2",
            "goal": "Assess the configured target safely.",
            "authorizer": "Jane Doe",
            "approval_reference": "ENG-1",
            "authorized_targets": "10.10.1.0/24",
            "target_type": "ip",
            "target_value": "10.10.2.5",
            "ports": "8080",
            "protocols": "tcp",
            "action": "start",
            "confirm": "true",
        },
    )
    assert mismatch.status_code in (400, 422)
    assert "Preflight failed" in mismatch.text
    auto = client.post(
        "/ui/projects",
        data={
            "name": "Should Not Create 3",
            "goal": "Assess the configured target safely.",
            "authorizer": "Jane Doe",
            "approval_reference": "ENG-1",
            "authorized_targets": "10.10.1.13/32",
            "target_type": "ip",
            "target_value": "10.10.1.13",
            "ports": "8080",
            "protocols": "tcp",
            "exploitation_mode": "auto",
            "action": "start",
            "confirm": "true",
        },
    )
    assert auto.status_code in (400, 422)
    assert len(client.get("/api/projects").json()) == before

    # Bare legacy creation still saves safe defaults and redirects.
    created = client.post(
        "/ui/projects",
        data={"name": "Default Lab", "goal": "Assess the default lab target."},
        follow_redirects=False,
    )
    assert created.status_code == 303
    project_id = created.headers["location"].rsplit("/", 1)[-1]
    project = client.get(f"/api/projects/{project_id}").json()
    assert project["default_max_tasks"] == 12
    assert project["default_allow_recon_loop"] is True
    assert project["default_orchestration_mode"] == "autonomous"
    assert project["exploitation_mode"] == "copilot"


def test_clone_and_archive_project_template(
    client: TestClient, http_lab: int
) -> None:
    project_id = _create_project(client, "Clone Source")
    _scope(client, project_id, http_lab)
    source = client.get(f"/api/projects/{project_id}").json()

    cloned = client.post(
        f"/api/projects/{project_id}/clone", json={"name": "Clone Copy"}
    )
    assert cloned.status_code == 201
    clone = cloned.json()
    assert clone["name"] == "Clone Copy"
    assert clone["description"] == source["description"]
    assert clone["goal"] == source["goal"]
    assert clone["default_max_tasks"] == source["default_max_tasks"]
    assert clone["authorization"]["authorizer"] == "Jane Doe"
    assert clone["authorization"]["approval_reference"] == "ASSESS-1"
    assert len(clone["scope_rules"]) == 1
    assert clone["scope_rules"][0]["ports"] == [http_lab]
    clone_assessments = client.get(
        f"/api/projects/{clone['id']}/assessments"
    ).json()
    assert len(clone_assessments) == 1
    assert clone_assessments[0]["run_number"] == 1
    assert clone_assessments[0]["authorization_snapshot"]["authorizer"] == "Jane Doe"

    ui_clone = client.post(
        f"/ui/projects/{project_id}/clone",
        data={"name": "UI Clone"},
        follow_redirects=False,
    )
    assert ui_clone.status_code == 303
    assert ui_clone.headers["location"].startswith("/projects/")

    archived = client.post(
        f"/ui/projects/{clone['id']}/archive",
        data={"confirm": "true"},
        follow_redirects=False,
    )
    assert archived.status_code == 303
    assert client.get(f"/api/projects/{clone['id']}").json()["status"] == "archived"
    assert client.get(f"/assessments/{clone_assessments[0]['id']}").status_code == 200


def test_assessment_run_overrides_and_pipeline_ui(
    client: TestClient, worker: JobWorker, http_lab: int
) -> None:
    project_id = _create_project(client, "Override Lab")
    _scope(client, project_id, http_lab)
    started = client.post(
        f"/ui/projects/{project_id}/assessments",
        data={
            "objective": "Override run",
            "label": "Override",
            "max_tasks": "12",
            "allow_recon_loop": "true",
            "background": "true",
            "exploitation_mode": "auto",
            "exploitation_mode_confirm": "true",
            "orchestration_mode": "standard",
        },
        follow_redirects=False,
    )
    assert started.status_code == 303
    assessment_id = started.headers["location"].rsplit("/", 1)[-1]
    assessment = client.get(f"/api/assessments/{assessment_id}").json()
    assert assessment["exploitation_mode"] == "auto"
    assert assessment["orchestration_mode"] == "standard"
    assert assessment["max_tasks"] == 12
    assert assessment["allow_recon_loop"] is True
    while worker.run_once():
        pass

    page = client.get(f"/assessments/{assessment_id}")
    assert page.status_code == 200
    assert "Assessment pipeline" in page.text
    for label in ("Recon", "Research", "Validation", "Findings", "Exploitation", "Report"):
        assert label in page.text
    assert "Configuration snapshot" in page.text
    assert "Run metadata" in page.text
    assert "Scope rules" in page.text
    assert "Exploitation: auto · Orchestration: standard" in page.text
    assert "Run again / Start new assessment" in page.text
    assert "Archive assessment" in page.text
    assert "not_performed" in page.text
    assert "Recon and evidence" in page.text
    assert "Research" in page.text
    assert "Run health" in page.text
    assert f'action="/ui/assessments/{assessment_id}/cancel"' not in page.text
    assert "Advanced / manual operations" in page.text
    assert f"/ui/projects/{project_id}/validation/run?assessment_id={assessment_id}" in page.text
    assert f"/ui/projects/{project_id}/exploitation/run?assessment_id={assessment_id}" in page.text
    assert "Run bounded recon loop" in page.text
    project_page = client.get(f"/projects/{project_id}")
    assert "Legacy/manual quick actions" in project_page.text
    assert 'id="advanced-runtime"' in project_page.text
    assert "Open current assessment" in project_page.text


def test_ui_start_assessment_rejects_auto_without_confirm(
    client: TestClient, http_lab: int
) -> None:
    project_id = _create_project(client, "Override Guard Lab")
    _scope(client, project_id, http_lab)
    rejected = client.post(
        f"/ui/projects/{project_id}/assessments",
        data={
            "objective": "Unsafe override",
            "max_tasks": "12",
            "exploitation_mode": "auto",
            "background": "true",
        },
    )
    assert rejected.status_code in (400, 422)
    assessments = client.get(f"/api/projects/{project_id}/assessments").json()
    assert len(assessments) == 1


def test_dashboard_is_default_and_shows_assessment_workspaces(
    client: TestClient,
) -> None:
    home = client.get("/")
    assert home.status_code == 200
    assert "<h1>Dashboard</h1>" in home.text
    assert "Assessment workspaces" in home.text
    assert 'href="/"' in home.text
    assert 'href="/projects"' in home.text
    assert "Create project template" not in home.text

    projects = client.get("/projects")
    assert projects.status_code == 200
    assert "Project templates" in projects.text
    assert "+ New project template" in projects.text
    assert "Create project template" not in projects.text

    project_id = _create_project(client, "Dashboard Workspace Lab")
    home = client.get("/")
    assert f'href="/projects/{project_id}"' in home.text
    assert "Dashboard Workspace Lab" in home.text
    assert f'action="/ui/projects/{project_id}/delete"' in home.text
    assessments = client.get(f"/api/projects/{project_id}/assessments").json()
    assert f'href="/assessments/{assessments[0]["id"]}"' in home.text
    assert "dashboard" in home.text.lower()


def test_projects_catalog_lists_templates_filters_and_actions(
    client: TestClient, http_lab: int
) -> None:
    project_id = _create_project(client, "Catalog Lab")
    _scope(client, project_id, http_lab)
    catalog = client.get("/projects")
    assert catalog.status_code == 200
    assert "Catalog Lab" in catalog.text
    assert "authorized" in catalog.text
    assert "Initial assessment" not in catalog.text  # latest runs are assessment links
    assessments = client.get(f"/api/projects/{project_id}/assessments").json()
    assert f'href="/assessments/{assessments[0]["id"]}"' in catalog.text
    assert f'href="/projects/{project_id}"' in catalog.text
    assert f'action="/ui/projects/{project_id}/clone"' in catalog.text
    assert f'action="/ui/projects/{project_id}/archive"' in catalog.text
    assert f'action="/ui/projects/{project_id}/delete"' in catalog.text
    assert 'id="template-search"' in catalog.text
    assert 'id="template-status-filter"' in catalog.text
    assert 'data-template-row' in catalog.text

    response = client.post(
        "/ui/projects",
        data={
            "name": "Advanced Scope Lab",
            "goal": "Assess advanced scope target.",
            "authorizer": "Jane Doe",
            "approval_reference": "ENG-99",
            "authorized_targets": "127.0.0.1/32",
            "target_type": "ip",
            "target_value": "127.0.0.1",
            "ports": str(http_lab),
            "protocols": "tcp",
            "methods": ["http_get"],
            "max_rate_per_second": "5",
            "max_concurrency": "2",
            "exclude_target_type": "ip",
            "exclude_target_value": "127.0.0.2",
            "exclude_ports": "80",
            "exclude_protocols": "tcp",
            "action": "save",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    new_id = response.headers["location"].rsplit("/", 1)[-1]
    project = client.get(f"/api/projects/{new_id}").json()
    assert len(project["scope_rules"]) == 2
    allow = next(rule for rule in project["scope_rules"] if rule["action"] == "allow")
    exclude = next(rule for rule in project["scope_rules"] if rule["action"] == "exclude")
    assert allow["methods"] == ["http_get"]
    assert allow["max_rate_per_second"] == 5.0
    assert allow["max_concurrency"] == 2
    assert exclude["target_value"] == "127.0.0.2"
    assert exclude["ports"] == [80]


def test_project_new_form_preserves_values_on_error(client: TestClient) -> None:
    response = client.post(
        "/ui/projects",
        data={
            "name": "Preserve Me",
            "description": "Keep this description",
            "goal": "Keep this goal",
            "authorizer": "Jane Doe",
            "approval_reference": "ENG-7",
            "authorized_targets": "10.10.1.0/24",
            "target_type": "ip",
            "target_value": "10.10.2.5",
            "ports": "8080",
            "protocols": "tcp",
            "action": "start",
            "confirm": "true",
        },
    )
    assert response.status_code in (400, 422)
    assert "Preflight failed" in response.text
    assert 'value="Preserve Me"' in response.text
    assert "Keep this description" in response.text
    assert "Keep this goal" in response.text
    assert 'value="Jane Doe"' in response.text
    assert 'value="10.10.2.5"' in response.text
    assert "Create project template" in response.text
    assert len(client.get("/api/projects").json()) == 0


def test_project_new_form_has_no_approval_reference_or_document_upload(
    client: TestClient,
) -> None:
    page = client.get("/projects/new")
    assert page.status_code == 200
    assert "Approval reference" not in page.text
    assert "Authorization document" not in page.text
    assert "approval_reference" not in page.text
    assert "authorization_document" not in page.text
    response = client.post(
        "/ui/projects",
        data={
            "name": "Target Section Lab",
            "goal": "Assess target section flow.",
            "authorizer": "Jane Doe",
            "authorized_targets": "10.10.1.13/32",
            "target_type": "ip",
            "target_value": "10.10.1.13",
            "ports": "8080",
            "protocols": "tcp",
            "action": "save",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    project_id = response.headers["location"].rsplit("/", 1)[-1]
    project = client.get(f"/api/projects/{project_id}").json()
    assert project["authorization"]["authorizer"] == "Jane Doe"
    assert project["authorization"]["approval_reference"] == ""
    assert project["authorization"]["document_filename"] is None

def test_project_new_basic_tab_description_and_mandatory_goal(
    client: TestClient,
) -> None:
    page = client.get("/projects/new")
    assert page.status_code == 200
    assert 'for="description">Description' in page.text
    assert 'name="description"' in page.text
    assert "External web application assessment for Acme" in page.text
    assert 'for="goal">Goal' in page.text
    assert 'name="goal"' in page.text
    assert "Identify exploitable weaknesses on 10.10.1.13:8080" in page.text
    assert "supervisor/orchestrator uses this outcome-focused goal" in page.text
    assert "Default objective" not in page.text
    assert "Goals (optional" not in page.text

    rejected = client.post(
        "/ui/projects",
        data={"name": "Missing Goal Lab", "description": "Keep this description"},
    )
    assert rejected.status_code in (400, 422)
    assert "Goal is required" in rejected.text
    assert "Keep this description" in rejected.text
    assert len(client.get("/api/projects").json()) == 0

    saved = client.post(
        "/ui/projects",
        data={
            "name": "Description Goal Lab",
            "description": "A short project description",
            "goal": "Find and validate exploitable issues on the lab target.",
            "action": "save",
        },
        follow_redirects=False,
    )
    assert saved.status_code == 303
    project_id = saved.headers["location"].rsplit("/", 1)[-1]
    project = client.get(f"/api/projects/{project_id}").json()
    assert project["description"] == "A short project description"
    assert project["goal"] == "Find and validate exploitable issues on the lab target."
    assessments = client.get(f"/api/projects/{project_id}/assessments").json()
    snapshot = assessments[0]
    assert snapshot["config_snapshot"]["description"] == "A short project description"
    assert snapshot["config_snapshot"]["goal"] == (
        "Find and validate exploitable issues on the lab target."
    )
    detail = client.get(f"/projects/{project_id}")
    assert "Description (optional)" in detail.text
    assert "Goal (required)" in detail.text
    assert "A short project description" in detail.text
    assert "Find and validate exploitable issues on the lab target." in detail.text


def test_project_new_advanced_controls_and_multiple_exclusions(
    client: TestClient, http_lab: int
) -> None:
    page = client.get("/projects/new")
    assert page.status_code == 200
    assert 'name="method_mode"' in page.text
    assert 'id="methods_badge"' in page.text
    assert 'id="limits_badge"' in page.text
    assert 'id="exclusions_badge"' in page.text
    assert 'id="scope_policy_preview"' in page.text
    assert 'id="add_exclusion"' in page.text
    assert "id=\"ports_chips\"" in page.text or "id='ports_chips'" in page.text
    assert 'id="ports_chips"' in page.text
    assert 'id="protocols_chips"' in page.text

    from urllib.parse import urlencode

    pairs = [
            ("name", "Advanced Exclusions Lab"),
            ("goal", "Assess advanced exclusion handling."),
            ("authorizer", "Jane Doe"),
            ("authorized_targets", "127.0.0.1/32\n127.0.0.2/32"),
            ("target_type", "ip"),
            ("target_value", "127.0.0.1"),
            ("ports", "8080"),
            ("protocols", "tcp"),
            ("method_mode", "restrict"),
            ("methods", "http_get"),
            ("methods", "http_methods"),
            ("max_rate_per_second", "3"),
            ("max_concurrency", "1"),
            ("exclude_target_type", "ip"),
            ("exclude_target_value", "127.0.0.2"),
            ("exclude_ports", "80"),
            ("exclude_protocols", "tcp"),
            ("exclude_target_type", "domain"),
            ("exclude_target_value", "skip.example.com"),
            ("exclude_ports", ""),
            ("exclude_protocols", ""),
            ("action", "save"),
    ]
    response = client.post(
        "/ui/projects",
        content=urlencode(pairs).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    project_id = response.headers["location"].rsplit("/", 1)[-1]
    project = client.get(f"/api/projects/{project_id}").json()
    assert len(project["scope_rules"]) == 3
    allow = next(rule for rule in project["scope_rules"] if rule["action"] == "allow")
    excludes = [rule for rule in project["scope_rules"] if rule["action"] == "exclude"]
    assert allow["methods"] == ["http_get", "http_methods"]
    assert allow["max_rate_per_second"] == 3.0
    assert allow["max_concurrency"] == 1
    assert {rule["target_value"] for rule in excludes} == {
        "127.0.0.2",
        "skip.example.com",
    }

    blocked = client.post(
        "/ui/projects",
        data={
            "name": "Blocked Scope Lab",
            "goal": "Should fail because exclusion blocks allow.",
            "authorizer": "Jane Doe",
            "authorized_targets": "127.0.0.1/32",
            "target_type": "ip",
            "target_value": "127.0.0.1",
            "ports": "8080",
            "protocols": "tcp",
            "exclude_target_type": "ip",
            "exclude_target_value": "127.0.0.1",
            "exclude_ports": "8080",
            "exclude_protocols": "tcp",
            "action": "save",
        },
    )
    assert blocked.status_code in (400, 422)
    assert "entire allow scope" in blocked.text

    no_methods = client.post(
        "/ui/projects",
        data={
            "name": "Restrict Without Methods Lab",
            "goal": "Should fail without selected methods.",
            "authorizer": "Jane Doe",
            "authorized_targets": "127.0.0.1/32",
            "target_type": "ip",
            "target_value": "127.0.0.1",
            "ports": "8080",
            "protocols": "tcp",
            "method_mode": "restrict",
            "action": "save",
        },
    )
    assert no_methods.status_code in (400, 422)
    assert "Select at least one method" in no_methods.text


def test_assessments_page_tabs_filters_pagination_and_actions(
    client: TestClient,
) -> None:
    created = client.post(
        "/api/projects",
        json={
            "name": "Assessments Index Lab",
            "goal": "Validate the assessments index page.",
            "default_allow_recon_loop": False,
        },
    )
    assert created.status_code == 201
    project_id = created.json()["id"]
    started = client.post(
        f"/api/projects/{project_id}/assessments",
        json={
            "label": "Completed run",
            "start": True,
            "background": False,
            "max_tasks": 2,
            "orchestration_mode": "standard",
        },
    )
    assert started.status_code == 201
    completed = started.json()
    assert completed["status"] == "completed"

    page = client.get("/assessments")
    assert page.status_code == 200
    assert "assessment runs" in page.text.lower()
    assert "Active runs" in page.text
    assert "Awaiting approval" in page.text
    assert "Completed" in page.text
    assert "All" in page.text
    assert "assessment_search" in page.text
    assert "assessment_project_filter" in page.text
    assert "assessment_status_filter" in page.text
    assert "assessment_mode_filter" in page.text
    assert "assessment_date_from" not in page.text
    assert "assessment_date_to" not in page.text
    assert "assessment_sort" not in page.text
    assert "assessment_per_page" not in page.text
    assert 'href="/projects">+ Start new assessment' not in page.text
    assert 'class="btn btn-secondary" href="/projects/new">+ New project template' not in page.text
    assert "Assessments Index Lab" in page.text
    assert "Run #2" in page.text
    assert "Completed run" in page.text
    assert "Validate the assessments index page." in page.text
    assert "pipeline-mini" in page.text
    assert "data-copy-id" in page.text
    assert f'data-copy-id="{completed["id"]}"' in page.text
    assert "assessment-tabs" in page.text

    searched = client.get("/assessments?q=Completed+run")
    assert searched.status_code == 200
    assert "Completed run" in searched.text
    assert len(re.findall(r"data-assessment-row", searched.text)) == 1

    no_match = client.get("/assessments?q=no-such-assessment-xyz")
    assert no_match.status_code == 200
    assert "No assessments match these filters" in no_match.text
    assert "Clear filters" in no_match.text

    filtered = client.get(f"/assessments?project_id={project_id}&status=drafts")
    assert filtered.status_code == 200
    assert "Initial assessment" in filtered.text
    assert "Completed run" not in filtered.text

    archive_target = client.get(
        f"/assessments?project_id={project_id}&status=drafts"
    )
    assert archive_target.status_code == 200
    archived = client.post(
        f"/ui/assessments/{completed['id']}/archive",
        data={"next": "/assessments"},
        follow_redirects=False,
    )
    assert archived.status_code == 303
    assert archived.headers["location"] == "/assessments"
    assert client.get(f"/api/assessments/{completed['id']}").json()["status"] == "archived"


def test_active_assessment_cancel_requires_confirmation_and_snapshot_card(
    client: TestClient, http_lab: int
) -> None:
    project_id = _create_project(client, "Assessment Detail Actions Lab")
    _scope(client, project_id, http_lab)
    created = client.post(
        f"/api/projects/{project_id}/assessments",
        json={"label": "Draft actions", "start": False},
    )
    assert created.status_code == 201
    assessment_id = created.json()["id"]
    page = client.get(f"/assessments/{assessment_id}")
    assert page.status_code == 200
    assert "Configuration snapshot" in page.text
    assert "Authorized targets: 127.0.0.1/32" in page.text
    assert "Scope rules" in page.text
    assert "127.0.0.1" in page.text
    assert "Config hash" in page.text
    assert f'action="/ui/assessments/{assessment_id}/cancel"' in page.text
    assert 'name="confirm"' in page.text
    assert "Run again / Start new assessment" not in page.text

    unconfirmed = client.post(
        f"/ui/assessments/{assessment_id}/cancel",
        data={"next": "/assessments"},
        follow_redirects=False,
    )
    assert unconfirmed.status_code in (400, 422)
    assert client.get(f"/api/assessments/{assessment_id}").json()["status"] == "draft"
    confirmed = client.post(
        f"/ui/assessments/{assessment_id}/cancel",
        data={"confirm": "true", "next": "/assessments"},
        follow_redirects=False,
    )
    assert confirmed.status_code == 303
    assert confirmed.headers["location"] == "/assessments"
    assert client.get(f"/api/assessments/{assessment_id}").json()["status"] == "cancelled"
