from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from broski.agents.master import list_plan_task_types, validate_plan_task
from broski.agents.providers import LLMMessage, LLMProvider, LLMResponse
from broski.api.app import create_app
from broski.api.deps import get_llm_provider
from broski.core.config import Settings
from broski.core.errors import ValidationError


@contextmanager
def lab_server() -> Iterator[tuple[str, int]]:
    class Handler(BaseHTTPRequestHandler):
        def version_string(self) -> str:
            return "PlanLab/1.0"

        def do_GET(self) -> None:
            body = b"plan lab response"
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


class FakePlanProvider(LLMProvider):
    name = "fake-plan"
    model = "fake-plan-model"

    def __init__(self, *, planner_valid: bool = True) -> None:
        self.planner_valid = planner_valid
        self.systems: list[str] = []

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        system_text = system or ""
        self.systems.append(system_text)
        if "Master Assessment Orchestrator" in system_text:
            if self.planner_valid:
                text = json.dumps(
                    {
                        "tasks": [
                            {"task_type": "analysis_recon", "parameters": {}},
                            {
                                "task_type": "report_generate",
                                "parameters": {"report_type": "executive"},
                            },
                        ]
                    }
                )
            else:
                text = "not-json-planner-output"
        elif "Vulnerability Intelligence" in system_text:
            payload = json.loads(messages[0].content)
            findings = payload.get("findings", [])
            text = json.dumps(
                {
                    "findings": [
                        {
                            "id": item["id"],
                            "summary": "fake summary",
                            "likely_false_positive": False,
                            "false_positive_reason": None,
                        }
                        for item in findings
                    ]
                }
            )
        elif "Risk Analysis" in system_text:
            payload = json.loads(messages[0].content)
            findings = payload.get("findings", [])
            text = json.dumps(
                {
                    "findings": [
                        {"id": item["id"], "rationale": "fake rationale"}
                        for item in findings
                    ]
                }
            )
        else:
            text = "Fake recon narrative"
        return LLMResponse(
            text=text,
            provider=self.name,
            model=self.model,
            usage={"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6},
        )


def _app_with_provider(settings: Settings, provider: LLMProvider) -> FastAPI:
    app = create_app(settings)
    app.dependency_overrides[get_llm_provider] = lambda: provider
    return app


def _create_project(client: TestClient, name: str = "Plan Lab") -> str:
    created = client.post("/api/projects", json={"name": name})
    assert created.status_code == 201
    project_id: str = created.json()["id"]
    return project_id


def _setup_loop_project(client: TestClient, host: str, port: int) -> str:
    project_id = _create_project(client, name="Plan Loop Lab")
    updated = client.patch(
        f"/api/projects/{project_id}",
        json={"default_recon_approval_policy": "consequential"},
    )
    assert updated.status_code == 200
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            "authorizer": "Jane Doe",
            "approval_reference": "ENG-900",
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
            "methods": ["http_get", "vuln_scan"],
            "confirm": True,
        },
    )
    assert rule.status_code == 201
    return project_id


def test_plan_task_catalog_and_validation() -> None:
    catalog = {item["task_type"]: item for item in list_plan_task_types()}
    assert {
        "analysis_recon",
        "analysis_vuln",
        "analysis_evidence",
        "analysis_risk",
        "recon_intake",
        "recon_dns",
        "recon_web",
        "recon_ports",
        "recon_content",
        "recon_correlate",
        "recon_plan",
        "recon_validate",
        "recon_suite",
        "recon_loop",
        "research_intake",
        "research_vuln",
        "research_exposure",
        "research_exploit",
        "research_correlate",
        "research_validate",
        "research_suite",
        "validation_intake",
        "validation_evidence",
        "validation_precondition",
        "validation_qa",
        "validation_strategy",
        "validation_suite",
        "exploitation_suite",
        "lab_command",
        "report_generate",
        "agent_loop",
    } == set(catalog)
    assert validate_plan_task("analysis_recon", {}) == {}
    assert validate_plan_task("recon_loop", {}) == {"max_iterations": 3}
    assert validate_plan_task("exploitation_suite", {}) == {}
    assert validate_plan_task("report_generate", {}) == {"report_type": "technical"}
    with pytest.raises(ValidationError) as exc_info:
        validate_plan_task("unknown_task", {})
    assert exc_info.value.code == "invalid_plan_task"
    with pytest.raises(ValidationError):
        validate_plan_task("analysis_recon", {"unexpected": True})
    with pytest.raises(ValidationError):
        validate_plan_task("exploitation_suite", {"unexpected": True})
    with pytest.raises(ValidationError):
        validate_plan_task("recon_loop", {"max_iterations": 11})
    with pytest.raises(ValidationError):
        validate_plan_task("report_generate", {"report_type": "bogus"})


def test_deterministic_plan_runs_analysis_to_draft_report(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    project_id = _create_project(client)
    report_csv = (
        b"title,description,severity,cwe,cvss_score,asset,port,protocol,evidence\n"
        b"Plan finding,desc,high,CWE-79,7.5,10.0.0.5,80,tcp,proof\n"
    )
    ingest = client.post(
        f"/api/projects/{project_id}/ingest",
        files={"file": ("report.csv", report_csv, "text/csv")},
    )
    assert ingest.status_code == 200

    response = client.post(
        f"/api/projects/{project_id}/plans",
        json={"objective": "Triage existing findings and draft report", "max_tasks": 5},
        headers={"X-Actor-Id": "planner1"},
    )
    assert response.status_code == 201
    plan = response.json()
    plan_id = plan["id"]
    assert plan["status"] == "completed"
    assert plan["stop_reason"] == "all_tasks_completed"
    assert plan["objective"] == "Triage existing findings and draft report"
    assert plan["requested_by"] == "planner1"
    assert plan["max_tasks"] == 5
    assert plan["allow_recon_loop"] is False
    assert plan["llm_used"] is False
    assert plan["llm_errors"]
    assert plan["result_summary"]["planner_mode"] == "deterministic"
    assert plan["result_summary"]["skill_id"] == "assessment-orchestration"
    assert plan["result_summary"]["skill_version"] == "1.0.0"

    tasks = plan["tasks"]
    assert [task["task_type"] for task in tasks] == [
        "analysis_recon",
        "analysis_vuln",
        "analysis_evidence",
        "analysis_risk",
        "report_generate",
    ]
    assert all(task["status"] == "completed" for task in tasks)
    assert tasks[0]["depends_on"] == []
    for index in range(1, len(tasks)):
        assert tasks[index]["depends_on"] == [tasks[index - 1]["id"]]
    report_task = tasks[-1]
    assert report_task["report_id"]
    report = client.get(f"/api/reports/{report_task['report_id']}").json()
    assert report["report_type"] == "technical"
    assert report["status"] == "draft"
    assert "Plan Lab" in report["markdown_content"]
    assert "Plan finding" in report["markdown_content"]

    runs = client.get(f"/api/projects/{project_id}/agent-runs").json()
    master_runs = [run for run in runs if run["agent_name"] == "master_orchestrator"]
    assert len(master_runs) == 1
    assert master_runs[0]["skill_id"] == "assessment-orchestration"
    assert master_runs[0]["skill_version"] == "1.0.0"
    assert master_runs[0]["status"] == "succeeded"

    audit = client.get(f"/api/projects/{project_id}/audit").json()
    actions = [event["action"] for event in audit]
    for action in (
        "plan.created",
        "plan.started",
        "plan.task_started",
        "plan.task_completed",
        "plan.completed",
    ):
        assert action in actions

    fetched = client.get(f"/api/plans/{plan_id}")
    assert fetched.status_code == 200
    assert fetched.json()["id"] == plan_id
    listing = client.get(f"/api/projects/{project_id}/plans").json()
    assert [item["id"] for item in listing] == [plan_id]

    plan_page = client.get(f"/plans/{plan_id}")
    assert plan_page.status_code == 200
    assert "Assessment plan" in plan_page.text
    assert "analysis_recon" in plan_page.text
    assert "report_generate" in plan_page.text
    assert "completed" in plan_page.text
    project_page = client.get(f"/projects/{project_id}")
    assert "Assessment plans" in project_page.text
    assert f"/plans/{plan_id}" in project_page.text


def test_llm_planner_selection_and_invalid_fallback(settings: Settings) -> None:
    provider = FakePlanProvider(planner_valid=True)
    app = _app_with_provider(settings, provider)
    with TestClient(app) as client:
        project_id = _create_project(client, name="Planner Lab")
        response = client.post(
            f"/api/projects/{project_id}/plans",
            json={"objective": "Executive brief", "max_tasks": 4},
        )
        assert response.status_code == 201
        plan = response.json()
        assert plan["status"] == "completed"
        assert [task["task_type"] for task in plan["tasks"]] == [
            "analysis_recon",
            "report_generate",
        ]
        assert plan["tasks"][1]["parameters"] == {"report_type": "executive"}
        assert plan["llm_used"] is True
        assert plan["llm_errors"] == []
        assert plan["result_summary"]["planner_mode"] == "llm"
        assert plan["result_summary"]["planner_provider"] == "fake-plan"
        report_id = plan["tasks"][1]["report_id"]
        report = client.get(f"/api/reports/{report_id}").json()
        assert report["report_type"] == "executive"

        master_system = next(
            system for system in provider.systems if "Master Assessment Orchestrator" in system
        )
        assert "assessment-orchestration" in master_system
        assert "Assessment Plan Orchestration" in master_system
        assert "Skills provide methodology only" in master_system
        runs = client.get(f"/api/projects/{project_id}/agent-runs").json()
        master = next(run for run in runs if run["agent_name"] == "master_orchestrator")
        assert master["provider"] == "fake-plan"
        assert master["skill_id"] == "assessment-orchestration"

    invalid_provider = FakePlanProvider(planner_valid=False)
    invalid_app = _app_with_provider(settings, invalid_provider)
    with TestClient(invalid_app) as client:
        project_id = _create_project(client, name="Fallback Lab")
        response = client.post(
            f"/api/projects/{project_id}/plans", json={"max_tasks": 2}
        )
        assert response.status_code == 201
        plan = response.json()
        assert plan["status"] == "completed"
        assert [task["task_type"] for task in plan["tasks"]] == [
            "analysis_recon",
            "analysis_vuln",
        ]
        assert plan["result_summary"]["planner_mode"] == "deterministic"
        assert any("planner response rejected" in err for err in plan["llm_errors"])


def test_plan_pauses_for_recon_loop_approval_and_resumes(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with lab_server() as (host, port):
        project_id = _setup_loop_project(client, host, port)
        response = client.post(
            f"/api/projects/{project_id}/plans",
            json={
                "objective": "Recon then analyze",
                "max_tasks": 6,
                "allow_recon_loop": True,
            },
        )
        assert response.status_code == 201
        plan = response.json()
        plan_id = plan["id"]
        assert plan["status"] == "awaiting_approval"
        assert plan["stop_reason"] == "approval_required"
        tasks = plan["tasks"]
        assert len(tasks) == 6
        assert tasks[0]["task_type"] == "recon_loop"
        assert tasks[0]["status"] == "awaiting_approval"
        assert tasks[0]["loop_run_id"]
        assert all(task["status"] == "pending" for task in tasks[1:])

        loop_run = client.get(f"/api/loops/{tasks[0]['loop_run_id']}").json()
        assert loop_run["status"] == "awaiting_approval"
        pending = client.get(
            f"/api/approvals?project_id={project_id}&status=pending"
        ).json()
        assert len(pending) == 1

        blocked_resume = client.post(f"/api/plans/{plan_id}/resume")
        assert blocked_resume.status_code == 409
        assert blocked_resume.json()["code"] == "approval_pending"

        approved = client.post(
            f"/api/approvals/{pending[0]['id']}/approve",
            json={"reason": "approved for plan"},
            headers={"X-Actor-Id": "reviewer1"},
        )
        assert approved.status_code == 200
        resumed = client.post(
            f"/api/plans/{plan_id}/resume",
            headers={"X-Actor-Id": "reviewer1"},
        )
        assert resumed.status_code == 200
        finished_plan = resumed.json()
        assert finished_plan["status"] == "completed"
        assert finished_plan["stop_reason"] == "all_tasks_completed"
        assert all(task["status"] == "completed" for task in finished_plan["tasks"])
        assert finished_plan["tasks"][0]["loop_run_id"] == tasks[0]["loop_run_id"]
        report_id = finished_plan["tasks"][-1]["report_id"]
        assert report_id

        loop_after = client.get(f"/api/loops/{tasks[0]['loop_run_id']}").json()
        assert loop_after["status"] == "completed"
        jobs = client.get(f"/api/projects/{project_id}/jobs").json()
        assert {job["method"]: job["status"] for job in jobs} == {
            "http_get": "succeeded",
            "vuln_scan": "succeeded",
        }
        evidence = client.get(f"/api/projects/{project_id}/evidence").json()
        assert {item["kind"] for item in evidence} == {"http_response", "vuln_scan"}
        report = client.get(f"/api/reports/{report_id}").json()
        assert report["status"] == "draft"

        runs = client.get(f"/api/projects/{project_id}/agent-runs").json()
        master_runs = [
            run for run in runs if run["agent_name"] == "master_orchestrator"
        ]
        assert len(master_runs) == 2
        assert any(run["input_summary"]["resume"] for run in master_runs)
        audit = client.get(f"/api/projects/{project_id}/audit").json()
        actions = [event["action"] for event in audit]
        assert "plan.paused" in actions
        assert "plan.resumed" in actions
        assert "plan.completed" in actions


def test_plan_cancel_cleans_linked_loop_and_stops_resume(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with lab_server() as (host, port):
        project_id = _setup_loop_project(client, host, port)
        response = client.post(
            f"/api/projects/{project_id}/plans",
            json={"max_tasks": 2, "allow_recon_loop": True},
        )
        assert response.status_code == 201
        plan = response.json()
        plan_id = plan["id"]
        assert plan["status"] == "awaiting_approval"
        loop_run_id = plan["tasks"][0]["loop_run_id"]
        loop_run = client.get(f"/api/loops/{loop_run_id}").json()
        pending_job_id = loop_run["pending_job_id"]
        assert pending_job_id

        cancelled = client.post(f"/api/plans/{plan_id}/cancel")
        assert cancelled.status_code == 200
        cancelled_plan = cancelled.json()
        assert cancelled_plan["status"] == "cancelled"
        assert cancelled_plan["stop_reason"] == "cancelled"
        assert all(
            task["status"] == "cancelled" for task in cancelled_plan["tasks"]
        )
        loop_after = client.get(f"/api/loops/{loop_run_id}").json()
        assert loop_after["status"] == "cancelled"
        job = client.get(f"/api/jobs/{pending_job_id}").json()
        assert job["status"] == "cancelled"
        approvals = client.get(f"/api/approvals?project_id={project_id}").json()
        assert approvals[0]["status"] == "denied"

        resume = client.post(f"/api/plans/{plan_id}/resume")
        assert resume.status_code == 409
        assert resume.json()["code"] == "plan_not_resumable"
        cancel_again = client.post(f"/api/plans/{plan_id}/cancel")
        assert cancel_again.status_code == 409
        assert cancel_again.json()["code"] == "plan_not_cancellable"
        audit = client.get(f"/api/projects/{project_id}/audit").json()
        assert any(event["action"] == "plan.cancelled" for event in audit)
        page = client.get(f"/plans/{plan_id}")
        assert "cancelled" in page.text


def test_plan_validation_and_ui_form(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    project_id = _create_project(client, name="Plan UI Lab")
    invalid = client.post(
        f"/api/projects/{project_id}/plans", json={"max_tasks": 0}
    )
    assert invalid.status_code == 422
    missing = client.get("/api/plans/does-not-exist")
    assert missing.status_code == 404
    task_types = client.get("/api/plan-task-types")
    assert task_types.status_code == 200
    types = {item["task_type"] for item in task_types.json()}
    assert {"recon_loop", "report_generate", "analysis_risk"}.issubset(types)

    response = client.post(
        f"/ui/projects/{project_id}/plans",
        data={"objective": "UI plan", "max_tasks": "2"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    location = response.headers["location"]
    assert location.startswith("/plans/")
    page = client.get(location)
    assert page.status_code == 200
    assert "Assessment plan" in page.text
    assert "analysis_recon" in page.text
    assert "analysis_vuln" in page.text
    assert "completed" in page.text
    detail = client.get(f"/projects/{project_id}")
    assert "Assessment plans" in detail.text
    assert location in detail.text
