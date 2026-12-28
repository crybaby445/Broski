from __future__ import annotations

import json
import time
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from broski.agents.base import AgentContext, AgentOutcome
from broski.agents.providers import LLMMessage, LLMProvider, LLMResponse
from broski.api.app import create_app
from broski.api.deps import get_llm_provider
from broski.core.config import LLMSettings, PlanSettings, Settings, WorkerSettings
from broski.db.session import create_db_engine, create_session_factory, init_db
from broski.domain import findings as findings_service
from broski.domain import plans as plans_service
from broski.tools.worker import JobWorker


class BudgetPlannerProvider(LLMProvider):
    name = "fake-budget"
    model = "fake-budget-model"

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        system_text = system or ""
        if "Master Assessment Orchestrator" in system_text:
            text = json.dumps({"tasks": [{"task_type": "analysis_recon", "parameters": {}}]})
        elif "Vulnerability Intelligence" in system_text:
            payload = json.loads(messages[0].content)
            text = json.dumps(
                {
                    "findings": [
                        {
                            "id": item["id"],
                            "summary": "fake summary",
                            "likely_false_positive": False,
                            "false_positive_reason": None,
                        }
                        for item in payload.get("findings", [])
                    ]
                }
            )
        elif "Risk Analysis" in system_text:
            payload = json.loads(messages[0].content)
            text = json.dumps(
                {
                    "findings": [
                        {"id": item["id"], "rationale": "fake rationale"}
                        for item in payload.get("findings", [])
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


def _create_project(client: TestClient, name: str = "P1 Lab") -> str:
    response = client.post("/api/projects", json={"name": name})
    assert response.status_code == 201
    project_id: str = response.json()["id"]
    return project_id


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


def test_plan_task_catalog_declares_approval_policy(client: TestClient) -> None:
    catalog = {
        item["task_type"]: item for item in client.get("/api/plan-task-types").json()
    }
    for task_type in (
        "analysis_recon",
        "analysis_vuln",
        "analysis_evidence",
        "analysis_risk",
        "report_generate",
    ):
        assert catalog[task_type]["execution_class"] == "passive"
        assert catalog[task_type]["approval_policy"] == "none"
        assert catalog[task_type]["requires_operator_approval"] is False
    assert catalog["recon_loop"]["execution_class"] == "active"
    assert catalog["recon_loop"]["approval_policy"] == "gateway_per_action"
    assert catalog["recon_loop"]["requires_operator_approval"] is True


def test_bounded_task_retry_succeeds_and_records_history(
    settings: Settings, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    calls = {"count": 0}

    def flaky_analysis(task_type: str, context: AgentContext) -> AgentOutcome:
        calls["count"] += 1
        if calls["count"] == 1:
            return AgentOutcome(
                agent_name=task_type,
                run_id="flaky-failure",
                status="failed",
                output_summary={},
                error="transient failure",
            )
        return AgentOutcome(
            agent_name=task_type,
            run_id="flaky-success",
            status="succeeded",
            output_summary={"ok": True},
        )

    monkeypatch.setattr("broski.agents.master._run_analysis_task", flaky_analysis)
    app = create_app(settings)
    with TestClient(app) as client:
        project_id = _create_project(client, name="Retry Success Lab")
        response = client.post(
            f"/api/projects/{project_id}/plans", json={"max_tasks": 1}
        )
        assert response.status_code == 201
        plan = response.json()
        assert plan["status"] == "completed"
        assert plan["max_task_retries"] == 1
        task = plan["tasks"][0]
        assert task["status"] == "completed"
        assert task["attempt_count"] == 2
        assert calls["count"] == 2
        decision = plan["last_decision"]
        assert decision["outcome"] == "complete"
        assert len(plan["decision_history"]) >= 1
        assert plan["decision_history"][-1]["outcome"] == "complete"
        audit = client.get(f"/api/projects/{project_id}/audit").json()
        actions = [event["action"] for event in audit]
        assert "plan.task_retry_scheduled" in actions
        retry_event = next(
            event for event in audit if event["action"] == "plan.task_retry_scheduled"
        )
        assert retry_event["details"]["attempt_count"] == 2
        assert retry_event["details"]["previous_error"] == "transient failure"


def test_retry_exhaustion_and_no_retry_policy(
    settings: Settings, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)

    def always_fail(task_type: str, context: AgentContext) -> AgentOutcome:
        return AgentOutcome(
            agent_name=task_type,
            run_id="always-fail",
            status="failed",
            output_summary={},
            error="permanent failure",
        )

    monkeypatch.setattr("broski.agents.master._run_analysis_task", always_fail)
    app = create_app(settings)
    with TestClient(app) as client:
        project_id = _create_project(client, name="Retry Exhaust Lab")
        response = client.post(
            f"/api/projects/{project_id}/plans", json={"max_tasks": 2}
        )
        assert response.status_code == 201
        plan = response.json()
        assert plan["status"] == "failed"
        assert plan["stop_reason"] == "task_failed"
        tasks = plan["tasks"]
        assert tasks[0]["status"] == "failed"
        assert tasks[0]["attempt_count"] == 2
        assert tasks[1]["status"] == "skipped"
        assert plan["last_decision"]["outcome"] == "failed"
        assert plan["last_decision"]["reason"] == "task_failed"
        assert plan["decision_history"][-1]["outcome"] == "failed"
        audit = client.get(f"/api/projects/{project_id}/audit").json()
        actions = [event["action"] for event in audit]
        assert actions.count("plan.task_retry_scheduled") == 1
        assert "plan.decided" in actions

    no_retry_settings = settings.model_copy(
        update={"plans": PlanSettings(max_concurrent_tasks=2, max_task_retries=0)}
    )
    no_retry_app = create_app(no_retry_settings)
    with TestClient(no_retry_app) as client:
        project_id = _create_project(client, name="No Retry Lab")
        response = client.post(
            f"/api/projects/{project_id}/plans", json={"max_tasks": 1}
        )
        assert response.status_code == 201
        plan = response.json()
        assert plan["status"] == "failed"
        assert plan["tasks"][0]["attempt_count"] == 1
        audit = client.get(f"/api/projects/{project_id}/audit").json()
        assert all(
            event["action"] != "plan.task_retry_scheduled" for event in audit
        )


def test_preflight_rejects_missing_auth_and_empty_scope(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    project_id = _create_project(client, name="Preflight Missing Auth Lab")
    rejected = client.post(
        f"/api/projects/{project_id}/plans",
        json={"max_tasks": 2, "allow_recon_loop": True},
    )
    assert rejected.status_code == 422
    assert rejected.json()["code"] == "plan_preflight_failed"
    audit = client.get(f"/api/projects/{project_id}/audit").json()
    failed = next(
        event for event in audit if event["action"] == "plan.preflight_failed"
    )
    assert "missing_authorization" in failed["details"]["issues"]
    assert "no_scope_rules" in failed["details"]["issues"]

    rule = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "allow",
            "target_type": "ip",
            "target_value": "127.0.0.1",
            "ports": [80],
            "protocols": ["tcp"],
            "confirm": True,
        },
    )
    assert rule.status_code == 201
    rejected_scope = client.post(
        f"/api/projects/{project_id}/plans",
        json={"max_tasks": 2, "allow_recon_loop": True},
    )
    assert rejected_scope.status_code == 422
    audit = client.get(f"/api/projects/{project_id}/audit").json()
    failed_events = [
        event for event in audit if event["action"] == "plan.preflight_failed"
    ]
    assert len(failed_events) == 2
    assert failed_events[0]["details"]["issues"] == ["missing_authorization"]


def test_cancel_requested_during_observation_is_honored(
    settings: Settings, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    original_observe = __import__(
        "broski.agents.master", fromlist=["_observe_plan"]
    )._observe_plan

    def observe_then_cancel(session: Any, plan: Any) -> dict[str, Any]:
        plans_service.cancel_plan(session, plan_id=plan.id, actor_id="canceller")
        return original_observe(session, plan)

    monkeypatch.setattr("broski.agents.master._observe_plan", observe_then_cancel)
    app = create_app(settings)
    with TestClient(app) as client:
        project_id = _create_project(client, name="Cancel Observe Lab")
        response = client.post(
            f"/api/projects/{project_id}/plans", json={"max_tasks": 1}
        )
        assert response.status_code == 201
        plan = response.json()
        assert plan["status"] == "cancelled"
        assert plan["stop_reason"] == "cancelled"
        assert plan["cancel_requested"] is True
        assert plan["replan_count"] == 0
        assert plan["last_decision"]["outcome"] == "cancelled"
        assert plan["last_decision"]["reason"] == "cancel_requested"
        assert plan["decision_history"][-1]["outcome"] == "cancelled"
        assert plan["tasks"][0]["status"] == "completed"
        audit = client.get(f"/api/projects/{project_id}/audit").json()
        actions = [event["action"] for event in audit]
        assert "plan.cancel_requested" in actions
        assert "plan.cancelled" in actions
        assert "plan.decided" in actions


def test_non_retryable_failure_is_not_retried(
    settings: Settings, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)

    def non_retryable(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return {
            "status": "failed",
            "output_summary": {},
            "error": "approval denied",
            "retryable": False,
        }

    monkeypatch.setattr(
        "broski.agents.master._run_plan_task_in_thread", non_retryable
    )
    app = create_app(settings)
    with TestClient(app) as client:
        project_id = _create_project(client, name="No Retry Denied Lab")
        response = client.post(
            f"/api/projects/{project_id}/plans", json={"max_tasks": 1}
        )
        assert response.status_code == 201
        plan = response.json()
        assert plan["status"] == "failed"
        assert plan["tasks"][0]["attempt_count"] == 1
        audit = client.get(f"/api/projects/{project_id}/audit").json()
        assert all(
            event["action"] != "plan.task_retry_scheduled" for event in audit
        )


def test_worker_heartbeat_stays_alive_during_observation_replan(
    settings: Settings, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    test_settings = settings.model_copy(
        update={
            "worker": WorkerSettings(
                inline=False,
                poll_interval_seconds=0.01,
                lease_seconds=5.0,
                heartbeat_interval_seconds=0.02,
            )
        }
    )
    observed: dict[str, Any] = {}
    original_observe = __import__(
        "broski.agents.master", fromlist=["_observe_plan"]
    )._observe_plan

    def slow_observe(session: Any, plan: Any) -> dict[str, Any]:
        observed["before"] = plan.heartbeat_at
        observed["before_lease"] = plan.lease_expires_at
        time.sleep(0.12)
        with Session(bind=session.get_bind(), expire_on_commit=False) as probe:
            fresh = plans_service.get_plan(probe, plan.id)
            observed["after"] = fresh.heartbeat_at
            observed["after_lease"] = fresh.lease_expires_at
            observed["claimed_by"] = fresh.claimed_by
        return original_observe(session, plan)

    monkeypatch.setattr("broski.agents.master._observe_plan", slow_observe)
    app = create_app(test_settings)
    engine = create_db_engine(test_settings)
    init_db(engine)
    worker = JobWorker(test_settings, create_session_factory(engine))
    try:
        with TestClient(app) as client:
            project_id = _create_project(client, name="Heartbeat Observe Lab")
            queued = client.post(
                f"/api/projects/{project_id}/plans",
                json={"max_tasks": 1, "background": True},
            )
            assert queued.status_code == 201
            plan_id = queued.json()["id"]
            assert worker.run_once() is True
            plan = client.get(f"/api/plans/{plan_id}").json()
            assert plan["status"] == "completed"
    finally:
        engine.dispose()
    assert observed["claimed_by"]
    assert observed["after"] is not None
    assert observed["before"] is not None
    assert observed["after"] != observed["before"]
    assert observed["after_lease"] is not None
    assert observed["before_lease"] is not None


def test_llm_budget_exhaustion_falls_back_during_replan(
    settings: Settings, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    budget_settings = settings.model_copy(
        update={
            "llm": LLMSettings(
                max_calls_per_analysis=1,
                max_total_tokens_per_analysis=1000,
            ),
            "plans": PlanSettings(max_concurrent_tasks=2),
        }
    )
    provider = BudgetPlannerProvider()
    app = _app_with_provider(budget_settings, provider)
    with TestClient(app) as client:
        project_id = _create_project(client, name="Budget Replan Lab")
        csv = (
            b"title,description,severity,cwe,cvss_score,asset,port,protocol,evidence\n"
            b"Budget finding,desc,high,CWE-79,7.5,10.0.0.5,80,tcp,proof\n"
        )
        ingest = client.post(
            f"/api/projects/{project_id}/ingest",
            files={"file": ("report.csv", csv, "text/csv")},
        )
        assert ingest.status_code == 200
        _reset_findings_for_gaps(budget_settings, project_id)
        response = client.post(
            f"/api/projects/{project_id}/plans",
            json={"objective": "Budget fallback", "max_tasks": 5},
        )
        assert response.status_code == 201
        plan = response.json()
        assert plan["status"] == "completed"
        assert plan["llm_calls"] == 1
        assert any("replan:" in error for error in plan["llm_errors"])
        assert plan["replan_count"] == 1
        assert [task["task_type"] for task in plan["tasks"]] == [
            "analysis_recon",
            "analysis_vuln",
            "analysis_evidence",
            "analysis_risk",
            "report_generate",
        ]
        assert plan["last_decision"]["report_generated"] is True
