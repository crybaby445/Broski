from __future__ import annotations

import dataclasses
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from broski.agents import master as master_module
from broski.agents.registry import AGENT_REGISTRY, AgentRegistry, AgentSpec
from broski.api.app import create_app
from broski.core.config import Settings
from broski.domain import projects as project_service
from broski.tools.worker import JobWorker


def _create_project(client: TestClient, name: str) -> str:
    response = client.post("/api/projects", json={"name": name})
    assert response.status_code == 201
    project_id: str = response.json()["id"]
    return project_id


def _setup_scope(client: TestClient, project_id: str) -> None:
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            "authorizer": "Jane Doe",
            "approval_reference": "REC-1",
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
            "confirm": True,
        },
    )
    assert rule.status_code == 201


def test_agent_registry_catalog_and_registration() -> None:
    capabilities = {spec.task_type: spec for spec in AGENT_REGISTRY.capabilities()}
    assert set(capabilities) == {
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
    }
    assert capabilities["analysis_recon"].agent_id == "asset_intelligence"
    assert capabilities["analysis_recon"].factory is not None
    assert capabilities["recon_loop"].execution_class == "active"
    assert capabilities["recon_loop"].requires_operator_approval is True
    assert capabilities["recon_loop"].factory is None
    assert capabilities["exploitation_suite"].execution_class == "active"
    assert capabilities["exploitation_suite"].approval_policy == "exploitation_request_gate"
    assert capabilities["report_generate"].agent_id == "reporting"
    assert AGENT_REGISTRY.available_for_task("analysis_vuln") is True

    registry = AgentRegistry()
    spec = AgentSpec(
        agent_id="dummy",
        task_type="dummy_task",
        description="dummy",
        parameters={"type": "object"},
    )
    registry.register(spec)
    assert registry.get("dummy_task") == spec
    assert registry.available_for_task("dummy_task") is True
    try:
        registry.register(spec)
    except ValueError as exc:
        assert "already registered" in str(exc)
    else:
        raise AssertionError("duplicate registration should fail")
    assert registry.get("missing") is None
    assert registry.available_for_task("missing") is False


def test_plan_task_types_api_exposes_registry_agent_ids(client: TestClient) -> None:
    catalog = {
        item["task_type"]: item for item in client.get("/api/plan-task-types").json()
    }
    assert catalog["analysis_recon"]["agent_id"] == "asset_intelligence"
    assert catalog["analysis_vuln"]["agent_id"] == "vulnerability_analysis"
    assert catalog["analysis_evidence"]["agent_id"] == "evidence_validation"
    assert catalog["analysis_risk"]["agent_id"] == "risk_assessment"
    assert catalog["recon_loop"]["agent_id"] == "recon_loop"
    assert catalog["report_generate"]["agent_id"] == "reporting"


def test_runtime_preflight_stops_when_authorization_is_revoked(
    client: TestClient,
    session: Session,
    worker: JobWorker,
    monkeypatch: Any,
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    project_id = _create_project(client, "Runtime Revoked Lab")
    _setup_scope(client, project_id)
    queued = client.post(
        f"/api/projects/{project_id}/plans",
        json={"max_tasks": 2, "allow_recon_loop": True, "background": True},
    )
    assert queued.status_code == 201
    plan_id = queued.json()["id"]

    project = project_service.get_project(session, project_id)
    assert project.authorization is not None
    session.delete(project.authorization)
    session.commit()
    assert worker.run_once() is True
    plan = client.get(f"/api/plans/{plan_id}").json()
    assert plan["status"] == "blocked"
    assert plan["stop_reason"] == "plan_authorization_invalid"
    decision = plan["last_decision"]
    assert decision["outcome"] == "blocked"
    assert decision["action"] == "STOP"
    assert decision["reason"] == "plan_authorization_invalid"
    assert decision["runtime_preflight"]["issues"] == ["missing_authorization"]
    assert "plan_authorization_invalid" in decision["warnings"]
    actions = [
        event["action"]
        for event in client.get(f"/api/projects/{project_id}/audit").json()
    ]
    assert "plan.runtime_preflight_failed" in actions
    assert "plan.decided" in actions


def test_unavailable_registered_agent_fails_closed(
    settings: Settings, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    original_spec = AGENT_REGISTRY.get("analysis_recon")
    assert original_spec is not None
    custom = AgentRegistry()
    custom.register(dataclasses.replace(original_spec, available=False))
    monkeypatch.setattr(master_module, "AGENT_REGISTRY", custom)
    app = create_app(settings)
    with TestClient(app) as client:
        project_id = _create_project(client, "Unavailable Agent Lab")
        response = client.post(
            f"/api/projects/{project_id}/plans", json={"max_tasks": 1}
        )
        assert response.status_code == 201
        plan = response.json()
        assert plan["status"] == "failed"
        task = plan["tasks"][0]
        assert task["status"] == "failed"
        assert task["attempt_count"] == 1
        assert "unavailable" in (task["error"] or "").lower()
        assert plan["last_decision"]["outcome"] == "failed"
        assert plan["last_decision"]["action"] == "FAIL"
        audit = client.get(f"/api/projects/{project_id}/audit").json()
        assert all(
            event["action"] != "plan.task_retry_scheduled" for event in audit
        )


def test_invalid_task_result_is_rejected_as_non_retryable(
    settings: Settings, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)

    def invalid_result(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return {"status": "not-a-valid-status", "output_summary": ["bad"]}

    monkeypatch.setattr(
        master_module, "_run_plan_task_in_thread", invalid_result
    )
    app = create_app(settings)
    with TestClient(app) as client:
        project_id = _create_project(client, "Invalid Result Lab")
        response = client.post(
            f"/api/projects/{project_id}/plans", json={"max_tasks": 1}
        )
        assert response.status_code == 201
        plan = response.json()
        assert plan["status"] == "failed"
        task = plan["tasks"][0]
        assert task["status"] == "failed"
        assert task["attempt_count"] == 1
        assert "invalid_task_result" in (task["error"] or "")
        assert plan["last_decision"]["action"] == "FAIL"


def test_decision_actions_are_recorded(client: TestClient, monkeypatch: Any) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    project_id = _create_project(client, "Decision Action Lab")
    response = client.post(
        f"/api/projects/{project_id}/plans", json={"max_tasks": 2}
    )
    assert response.status_code == 201
    plan = response.json()
    assert plan["last_decision"]["outcome"] == "complete"
    assert plan["last_decision"]["action"] == "COMPLETE"
    assert plan["decision_history"][-1]["action"] == "COMPLETE"
    audit = client.get(f"/api/projects/{project_id}/audit").json()
    decided = next(event for event in audit if event["action"] == "plan.decided")
    assert decided["details"]["action"] == "COMPLETE"
