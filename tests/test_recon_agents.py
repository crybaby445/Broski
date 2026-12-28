from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from broski.agents.master import validate_plan_task
from broski.core.config import Settings
from broski.db.session import create_db_engine, create_session_factory, init_db
from broski.domain import projects as project_service
from broski.domain import recon as recon_service

FIXTURES = Path(__file__).parent / "fixtures"


def test_recon_agent_suite_api_and_project_section(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    created = client.post("/api/projects", json={"name": "Recon Agents Lab"})
    assert created.status_code == 201
    project_id = created.json()["id"]
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            "authorizer": "Jane Doe",
            "approval_reference": "RECON-1",
            "authorized_targets": ["10.10.10.0/24"],
        },
    )
    assert auth.status_code == 200
    rule = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "allow",
            "target_type": "cidr",
            "target_value": "10.10.10.0/24",
            "ports": [80, 443],
            "protocols": ["tcp"],
            "confirm": True,
        },
    )
    assert rule.status_code == 201
    ingest = client.post(
        f"/api/projects/{project_id}/ingest",
        files={
            "file": (
                "phase3_report.csv",
                (FIXTURES / "phase3_report.csv").read_bytes(),
                "text/csv",
            )
        },
    )
    assert ingest.status_code == 200

    suite = client.post(f"/api/projects/{project_id}/recon/analyze")
    assert suite.status_code == 200
    body = suite.json()
    assert body["project_id"] == project_id
    assert set(body["agents"]) == {
        "recon_intake",
        "recon_dns",
        "recon_web",
        "recon_ports",
        "recon_content",
        "recon_correlate",
        "recon_plan",
        "recon_validate",
    }
    assert len(body["agent_run_ids"]) == 8
    assert body["llm_used"] is False
    assert body["llm_errors"]
    by_agent = {output["agent"]: output for output in body["outputs"]}
    assert by_agent["recon_intake"]["scan_roots"]
    assert by_agent["recon_correlate"]["gaps"]
    assert by_agent["recon_validate"]["issue_count"] >= 0

    runs = client.get(f"/api/projects/{project_id}/agent-runs").json()
    names = {run["agent_name"] for run in runs}
    assert {
        "recon_intake",
        "recon_dns",
        "recon_web",
        "recon_ports",
        "recon_content",
        "recon_correlate",
        "recon_plan",
        "recon_validate",
    }.issubset(names)

    page = client.get(f"/projects/{project_id}")
    assert page.status_code == 200
    assert "Reconnaissance surface" in page.text
    assert "Run recon agents" in page.text
    assert 'id="recon"' in page.text

    assert validate_plan_task("recon_correlate", {}) == {}
    catalog = {
        item["task_type"] for item in client.get("/api/plan-task-types").json()
    }
    assert "recon_web" in catalog


def test_recon_endpoint_coverage_persistence_and_overview(
    settings: Settings,
) -> None:
    engine = create_db_engine(settings)
    init_db(engine)
    factory = create_session_factory(engine)
    with factory() as session:
        project = project_service.create_project(
            session, actor_id="tester", name="Recon Data Lab"
        )
        endpoint = recon_service.upsert_endpoint(
            session,
            project_id=project.id,
            url="http://10.0.0.5/login",
            status_code=200,
            title="Login",
            content_type="text/html",
            technology=["nginx", "PHP"],
            source="httpx",
            evidence_id="ev-1",
            details={"length": 123},
        )
        assert endpoint.path == "/login"
        endpoint = recon_service.upsert_endpoint(
            session,
            project_id=project.id,
            url="http://10.0.0.5/login",
            status_code=200,
            technology=["PHP", "jQuery"],
            evidence_id="ev-2",
        )
        assert endpoint.technology == ["nginx", "PHP", "jQuery"]
        assert endpoint.evidence_ids == ["ev-1", "ev-2"]

        coverage = recon_service.record_coverage(
            session,
            project_id=project.id,
            method="httpx",
            target="10.0.0.5",
            port=80,
            protocol="tcp",
            status="succeeded",
            job_id="job-1",
            result_count=1,
        )
        assert coverage.method == "httpx"
        assert len(recon_service.list_endpoints(session, project_id=project.id)) == 1
        assert len(recon_service.list_coverage(session, project_id=project.id)) == 1
        snapshot = recon_service.recon_snapshot(session, project)
        assert snapshot["endpoint_count"] == 1
        assert snapshot["coverage_by_method"] == {"httpx": 1}
        gaps = recon_service.derive_recon_gaps(session, project)
        codes = {gap["code"] for gap in gaps}
        assert "no_scope_roots" in codes
        correlation = recon_service.correlate_recon(session, project)
        assert "nginx" in correlation["technologies"]
        assert correlation["coverage"][0]["method"] == "httpx"
    engine.dispose()


def test_recon_extract_endpoints_from_adapter_summaries() -> None:
    summary = {
        "target_url": "http://10.0.0.5/",
        "endpoints": [
            {"url": "http://10.0.0.5/admin", "status": 403, "length": 10}
        ],
        "discovered": [
            {"path": "/robots.txt", "status": 200, "length": 33}
        ],
        "results": [
            {
                "url": "http://10.0.0.5/",
                "status_code": 200,
                "title": "Home",
                "tech": ["Nginx"],
                "webserver": "nginx",
            }
        ],
    }
    endpoints = recon_service.extract_endpoints(summary)
    urls = {item["url"] for item in endpoints}
    assert urls == {
        "http://10.0.0.5/admin",
        "http://10.0.0.5/robots.txt",
        "http://10.0.0.5/",
    }
    root = next(item for item in endpoints if item["url"] == "http://10.0.0.5/")
    assert root["status_code"] == 200
    assert root["technology"] == ["Nginx", "nginx"]
