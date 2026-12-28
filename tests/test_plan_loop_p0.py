from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from broski.agents.providers import LLMMessage, LLMProvider, LLMResponse
from broski.api.app import create_app
from broski.api.deps import get_llm_provider
from broski.core.config import PlanSettings, Settings
from broski.db.models import utcnow
from broski.db.session import create_db_engine, create_session_factory, init_db
from broski.domain import findings as findings_service
from broski.domain import plans as plans_service
from broski.tools.worker import JobWorker


class FakeReplanProvider(LLMProvider):
    name = "fake-replan"
    model = "fake-replan-model"

    def __init__(self) -> None:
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
            text = json.dumps(
                {
                    "tasks": [
                        {"task_type": "analysis_recon", "parameters": {}},
                    ]
                }
            )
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


def _create_project(client: TestClient, name: str = "P0 Lab") -> str:
    created = client.post("/api/projects", json={"name": name})
    assert created.status_code == 201
    project_id: str = created.json()["id"]
    return project_id


def _ingest_finding(client: TestClient, project_id: str) -> None:
    csv = (
        b"title,description,severity,cwe,cvss_score,asset,port,protocol,evidence\n"
        b"Replan finding,desc,high,CWE-79,7.5,10.0.0.5,80,tcp,proof\n"
    )
    response = client.post(
        f"/api/projects/{project_id}/ingest",
        files={"file": ("report.csv", csv, "text/csv")},
    )
    assert response.status_code == 200


def _reset_findings_for_gaps(settings: Settings, project_id: str) -> None:
    engine = create_db_engine(settings)
    init_db(engine)
    factory = create_session_factory(engine)
    with factory() as session:
        for finding in findings_service.list_findings(session, project_id=project_id):
            finding.validation_status = "unverified"
            if finding.risk_assessment is not None:
                session.delete(finding.risk_assessment)
        session.commit()
    engine.dispose()


@contextmanager
def _scope_client(client: TestClient, project_id: str) -> Iterator[None]:
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            "authorizer": "Jane Doe",
            "approval_reference": "P0-1",
            "authorized_targets": ["127.0.0.1/32"],
            "allowed_methods": ["http_get", "vuln_scan"],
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
            "confirm": True,
        },
    )
    assert rule.status_code == 201
    yield


def test_plan_preflight_passive_active_and_audit(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    project_id = _create_project(client, name="Preflight Lab")
    passive = client.post(
        f"/api/projects/{project_id}/plans", json={"max_tasks": 2}
    )
    assert passive.status_code == 201
    passive_plan = passive.json()
    preflight = passive_plan["preflight"]
    assert preflight["passive_only"] is True
    assert preflight["active_required"] is False
    assert preflight["passed"] is True
    assert preflight["authorization_present"] is False
    assert preflight["active_allowed"] is False
    assert "missing_authorization" in preflight["issues"]
    assert "no_scope_rules" in preflight["issues"]
    decision = passive_plan["last_decision"]
    assert decision["outcome"] == "complete"
    assert decision["report_generated"] is False
    assert decision["report_missing"] is True
    assert "report_not_generated" in decision["warnings"]
    assert "task_limit_reached" in decision["warnings"]
    assert decision["observation"]["findings"] == 0
    actions = [
        event["action"]
        for event in client.get(f"/api/projects/{project_id}/audit").json()
    ]
    assert "plan.preflight" in actions
    assert "plan.decided" in actions

    rejected = client.post(
        f"/api/projects/{project_id}/plans",
        json={"max_tasks": 2, "allow_recon_loop": True},
    )
    assert rejected.status_code == 422
    assert rejected.json()["code"] == "plan_preflight_failed"
    rejected_audit = client.get(f"/api/projects/{project_id}/audit").json()
    failed_events = [
        event for event in rejected_audit if event["action"] == "plan.preflight_failed"
    ]
    assert failed_events
    assert failed_events[0]["details"]["passive_only"] is False
    plans = client.get(f"/api/projects/{project_id}/plans").json()
    assert len(plans) == 1

    with _scope_client(client, project_id):
        queued_active = client.post(
            f"/api/projects/{project_id}/plans",
            json={"max_tasks": 2, "allow_recon_loop": True, "background": True},
        )
        assert queued_active.status_code == 201
        active_plan = queued_active.json()
        assert active_plan["status"] == "queued"
        active_preflight = active_plan["preflight"]
        assert active_preflight["active_required"] is True
        assert active_preflight["authorization_present"] is True
        assert active_preflight["allow_scope_rule_count"] == 1
        assert active_preflight["active_allowed"] is True
        assert active_preflight["passed"] is True
        assert active_plan["deadline_at"] is not None
        assert active_plan["max_cycles"] >= 1
        assert active_plan["max_replans"] >= 0
        cancelled = client.post(f"/api/plans/{active_plan['id']}/cancel")
        assert cancelled.status_code == 200


def test_replan_observation_and_report_completion(
    settings: Settings, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    provider = FakeReplanProvider()
    app = _app_with_provider(settings, provider)
    with TestClient(app) as client:
        project_id = _create_project(client, name="Replan Lab")
        _ingest_finding(client, project_id)
        _reset_findings_for_gaps(settings, project_id)
        response = client.post(
            f"/api/projects/{project_id}/plans",
            json={"objective": "Observe and replan", "max_tasks": 5},
        )
        assert response.status_code == 201
        plan = response.json()
        assert plan["status"] == "completed"
        assert plan["stop_reason"] == "all_tasks_completed"
        assert plan["replan_count"] == 1
        assert plan["cycle_count"] == 2
        tasks = plan["tasks"]
        assert [task["task_type"] for task in tasks] == [
            "analysis_recon",
            "analysis_vuln",
            "analysis_evidence",
            "analysis_risk",
            "report_generate",
        ]
        replanned = tasks[1:]
        assert all(
            task["input_summary"].get("replan_cycle") == 2 for task in replanned
        )
        assert all(
            task["input_summary"].get("replan_mode") == "deterministic"
            for task in replanned
        )
        assert tasks[-1]["report_id"]
        decision = plan["last_decision"]
        assert decision["outcome"] == "complete"
        assert decision["report_generated"] is True
        assert decision["report_missing"] is False
        assert decision["replan_blocked_reason"] is None
        assert decision["warnings"] == []
        assert decision["observation"]["findings"] == 1
        assert decision["observation"]["gaps"] == []
        assert decision["gaps"] == []
        assert plan["preflight"]["passive_only"] is True
        assert plan["result_summary"]["replan_count"] == 1
        assert plan["result_summary"]["last_decision"]["outcome"] == "complete"
        actions = [
            event["action"]
            for event in client.get(f"/api/projects/{project_id}/audit").json()
        ]
        assert "plan.preflight" in actions
        assert "plan.decided" in actions
        assert "plan.replanned" in actions
        assert "plan.completed" in actions
        page = client.get(f"/plans/{plan['id']}")
        assert page.status_code == 200
        assert "Last decision" in page.text
        assert "Preflight" in page.text
        assert "Cycles / replans" in page.text


def test_replan_limit_and_unresolved_gap_warnings(
    settings: Settings, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    test_settings = settings.model_copy(
        update={"plans": PlanSettings(max_concurrent_tasks=2, max_replans=1)}
    )
    provider = FakeReplanProvider()
    app = _app_with_provider(test_settings, provider)
    with TestClient(app) as client:
        project_id = _create_project(client, name="Replan Limit Lab")
        _ingest_finding(client, project_id)
        _reset_findings_for_gaps(test_settings, project_id)
        response = client.post(
            f"/api/projects/{project_id}/plans",
            json={"objective": "Bounded replan", "max_tasks": 3},
        )
        assert response.status_code == 201
        plan = response.json()
        assert plan["status"] == "awaiting_approval"
        assert plan["stop_reason"] == "review_required"
        assert plan["review_acknowledged"] is False
        assert plan["replan_count"] == 1
        assert plan["cycle_count"] == 2
        assert [task["task_type"] for task in plan["tasks"]] == [
            "analysis_recon",
            "analysis_vuln",
            "analysis_evidence",
        ]
        decision = plan["last_decision"]
        assert decision["outcome"] == "await_review"
        assert decision["action"] == "REVIEW"
        assert decision["reason"] == "review_required"
        assert decision["replan_blocked_reason"] == "replan_limit_reached"
        assert "evidence_review_required" in decision["warnings"]
        assert "unassessed_findings" in decision["validation_gaps"]
        assert "unassessed_findings" in decision["gaps"]
        assert "missing_report" in decision["gaps"]
        page = client.get(f"/plans/{plan['id']}")
        assert page.status_code == 200
        assert "Paused for evidence review" in page.text

        resumed = client.post(f"/api/plans/{plan['id']}/resume")
        assert resumed.status_code == 200
        finished = resumed.json()
        assert finished["status"] == "completed"
        assert finished["review_acknowledged"] is True
        final_decision = finished["last_decision"]
        assert final_decision["outcome"] == "complete"
        assert final_decision["action"] == "COMPLETE"
        assert final_decision["replan_blocked_reason"] == "replan_limit_reached"
        assert "replan_limit_reached" in final_decision["warnings"]
        assert "unresolved_gaps" in final_decision["warnings"]
        assert "report_not_generated" in final_decision["warnings"]
        assert "review_acknowledged" in final_decision["warnings"]
        assert final_decision["report_generated"] is False
        audit_actions = [
            event["action"]
            for event in client.get(f"/api/projects/{project_id}/audit").json()
        ]
        assert "plan.review_acknowledged" in audit_actions
        assert "plan.completed" in audit_actions


def test_plan_deadline_limit_blocks_with_decision(
    client: TestClient,
    session: Session,
    worker: JobWorker,
    monkeypatch: Any,
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    project_id = _create_project(client, name="Deadline Lab")
    queued = client.post(
        f"/api/projects/{project_id}/plans",
        json={"max_tasks": 2, "background": True},
    )
    assert queued.status_code == 201
    plan_id = queued.json()["id"]
    stored = plans_service.get_plan(session, plan_id)
    stored.deadline_at = utcnow() - timedelta(minutes=1)
    session.commit()
    assert worker.run_once() is True
    plan = client.get(f"/api/plans/{plan_id}").json()
    assert plan["status"] == "blocked"
    assert plan["stop_reason"] == "plan_deadline_exceeded"
    assert plan["cycle_count"] == 0
    decision = plan["last_decision"]
    assert decision["outcome"] == "blocked"
    assert decision["reason"] == "plan_deadline_exceeded"
    assert decision["cycle"] == 0
    assert "plan_deadline_exceeded" in decision["warnings"]
    actions = [
        event["action"]
        for event in client.get(f"/api/projects/{project_id}/audit").json()
    ]
    assert "plan.decided" in actions
    assert "plan.blocked" in actions
