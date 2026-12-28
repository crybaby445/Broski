from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient

from broski.agents.providers import LLMMessage, LLMProvider, LLMResponse
from broski.api.app import create_app
from broski.api.deps import get_llm_provider
from broski.core.config import Settings
from broski.db.models import Job
from broski.db.session import create_db_engine, create_session_factory, init_db
from broski.domain import projects as project_service
from broski.domain import recon as recon_service
from broski.domain import reports as reports_service


@contextmanager
def _lab_server() -> Iterator[tuple[str, int]]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b"lab"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "127.0.0.1", int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


class RecordingPlannerProvider(LLMProvider):
    name = "fake-autonomous"
    model = "fake-autonomous-model"

    def __init__(self) -> None:
        self.messages: list[str] = []
        self.systems: list[str] = []

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        self.systems.append(system or "")
        self.messages.append(messages[0].content)
        text = json.dumps(
            {
                "tasks": [
                    {"task_type": "analysis_recon", "parameters": {}},
                    {
                        "task_type": "report_generate",
                        "parameters": {"report_type": "technical"},
                    },
                ]
            }
        )
        return LLMResponse(
            text=text,
            provider=self.name,
            model=self.model,
            usage={"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10},
        )


def _app(settings: Settings) -> FastAPI:
    app = create_app(settings)
    provider = RecordingPlannerProvider()
    app.dependency_overrides[get_llm_provider] = lambda: provider
    app.state.test_provider = provider
    return app


def _create_project(client: TestClient, name: str = "Autonomous Recon Lab") -> str:
    response = client.post("/api/projects", json={"name": name})
    assert response.status_code == 201
    return str(response.json()["id"])


def _setup_scope(client: TestClient, project_id: str, host: str, port: int) -> None:
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            "authorizer": "Jane Doe",
            "approval_reference": "AUTO-1",
            "authorized_targets": ["127.0.0.1/32"],
        },
    )
    assert auth.status_code == 200
    rule = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "allow",
            "target_type": "ip",
            "target_value": host,
            "ports": [port],
            "protocols": ["tcp"],
            "confirm": True,
        },
    )
    assert rule.status_code == 201


def test_autonomous_planner_payload_includes_recon_context(
    settings: Settings, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with _lab_server() as (host, port):
        app = _app(settings)
        with TestClient(app) as client:
            project_id = _create_project(client)
            _setup_scope(client, project_id, host, port)
            response = client.post(
                f"/api/projects/{project_id}/plans",
                json={
                    "objective": "Assess the authorized web target",
                    "max_tasks": 5,
                    "allow_recon_loop": True,
                    "orchestration_mode": "autonomous",
                },
            )
            assert response.status_code == 201
            plan = response.json()
            assert plan["orchestration_mode"] == "autonomous"
            assert plan["result_summary"]["planner_mode"] == "llm"
            provider: RecordingPlannerProvider = app.state.test_provider
            planner_payloads = [
                json.loads(content)
                for content in provider.messages
                if "allowed_task_types" in content
            ]
            assert planner_payloads
            payload = planner_payloads[0]
            assert payload["orchestration_mode"] == "autonomous"
            assert "recon" in payload
            assert "http_get" in payload["recon"]["allowed_methods"]
            assert "vuln_scan" in payload["recon"]["allowed_methods"]
            assert payload["recon"]["gaps"]
            assert "recon_loop" in [
                item["task_type"] for item in payload["allowed_task_types"]
            ]


def test_autonomous_recon_trigger_falls_back_and_blocks_active_without_scope(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    project_id = _create_project(client, "Autonomous Fallback Lab")

    rejected = client.post(
        f"/api/projects/{project_id}/recon/run",
        json={"max_tasks": 5, "allow_recon_loop": True, "background": False},
    )
    assert rejected.status_code == 422
    assert rejected.json()["code"] == "plan_preflight_failed"

    passive = client.post(
        f"/api/projects/{project_id}/recon/run",
        json={"max_tasks": 7, "allow_recon_loop": False, "background": False},
    )
    assert passive.status_code == 201
    plan = passive.json()
    assert plan["orchestration_mode"] == "autonomous"
    assert plan["status"] == "completed"
    assert plan["stop_reason"] == "all_tasks_completed"
    assert [task["task_type"] for task in plan["tasks"]] == [
        "recon_suite",
        "research_suite",
        "validation_suite",
        "analysis_vuln",
        "analysis_evidence",
        "analysis_risk",
        "report_generate",
    ]
    assert plan["result_summary"]["planner_mode"] == "deterministic"
    suite_task = plan["tasks"][0]
    assert suite_task["status"] == "completed"
    suite_output = suite_task["output_summary"]["recon_suite"]
    assert suite_output["agents"]
    assert len(suite_output["agent_run_ids"]) == 8
    assert plan["tasks"][-1]["report_id"]

    detail = client.get(f"/projects/{project_id}")
    assert detail.status_code == 200
    assert "Autonomous recon workflow" in detail.text
    assert "Run autonomous recon" in detail.text


def test_leads_coverage_loop_link_and_report_recon_section(
    settings: Settings,
) -> None:
    engine = create_db_engine(settings)
    init_db(engine)
    factory = create_session_factory(engine)
    with factory() as session:
        project = project_service.create_project(
            session, actor_id="tester", name="Lead Report Lab"
        )
        job = Job(
            id="job-recon-1",
            project_id=project.id,
            method="subfinder",
            target="example.com",
            status="succeeded",
            requested_by="tester",
        )
        session.add(job)
        session.flush()
        recon_service.record_job_recon_result(
            session,
            project_id=project.id,
            job=job,
            summary={
                "target_url": "http://example.com/",
                "subdomains": [{"host": "app.example.com"}, {"host": "api.example.com"}],
                "subdomain_count": 2,
            },
            evidence_id="ev-recon-1",
        )
        leads = recon_service.list_leads(session, project_id=project.id)
        assert [lead.value for lead in leads] == ["api.example.com", "app.example.com"]
        coverage = recon_service.list_coverage(session, project_id=project.id)
        assert coverage[0].method == "subfinder"
        assert coverage[0].result_count == 2
        linked = recon_service.link_coverage_to_loop(
            session,
            project_id=project.id,
            method="subfinder",
            target="example.com",
            port=None,
            protocol=None,
            loop_run_id="loop-1",
            job_id=job.id,
        )
        assert linked is not None
        assert linked.loop_run_id == "loop-1"
        assert linked.result_count == 2
        report = reports_service.generate_report(
            session,
            actor_id="tester",
            project_id=project.id,
            report_type="attack_surface",
        )
        assert "Reconnaissance summary" in report.markdown_content
        assert "Discovery leads" in report.markdown_content
        assert "app.example.com" in report.markdown_content
        assert "Recon gaps" in report.markdown_content
        assert report.structured_data["counts"]["recon_leads"] == 2
        assert report.structured_data["counts"]["recon_coverage"] == 1
    engine.dispose()
