from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.agents.contracts import (
    ActionType,
    AgentBudgetLimits,
    AgentDefinitionSpec,
    ApprovalPolicy,
    CapabilityDomain,
    ExecutionClass,
)
from broski.agents.master import create_assessment_plan, resume_assessment_plan
from broski.agents.providers.base import LLMMessage, LLMProvider, LLMResponse
from broski.agents.registry import AGENT_REGISTRY
from broski.agents.runtime import resume_agent_session, run_agent_loop
from broski.core.config import Settings
from broski.core.errors import BroskiError
from broski.db.models import (
    ApprovalRequest,
    Asset,
    AuthorizationRecord,
    Evidence,
    Job,
    Service,
)
from broski.domain import agent_budgets as budgets_service
from broski.domain import agent_campaigns as campaigns_service
from broski.domain import capabilities as capability_service
from broski.domain import jobs as job_service
from broski.domain.audit import list_audit_events
from broski.domain.policy import TOOL_SPECS
from broski.tools.adapters import get_adapter


class ScriptedProvider(LLMProvider):
    name = "scripted-capabilities"
    model = "scripted-capabilities-model"

    def __init__(self, responses: list[dict[str, Any] | str]) -> None:
        self._responses = list(responses)
        self.calls = 0

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        self.calls += 1
        if not self._responses:
            raise AssertionError("provider called more times than scripted")
        item = self._responses.pop(0)
        text = item if isinstance(item, str) else json.dumps(item)
        return LLMResponse(
            text=text,
            provider=self.name,
            model=self.model,
            usage={"total_tokens": 10},
        )


@contextmanager
def http_lab() -> Iterator[tuple[str, int]]:
    class Handler(BaseHTTPRequestHandler):
        def version_string(self) -> str:
            return "CapabilitiesLab/1.0"

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            if path == "/":
                status, headers, body = (
                    200,
                    {"Content-Type": "text/plain", "Server": "CapabilitiesLab/1.0"},
                    b"hello from capabilities lab",
                )
            else:
                status, headers, body = (404, {"Content-Type": "text/plain"}, b"nope")
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "127.0.0.1", int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _limits(**overrides: Any) -> AgentBudgetLimits:
    values: dict[str, Any] = {
        "max_turns": 5,
        "max_tool_calls": 3,
        "max_tokens": 1000,
        "max_cost_micros": None,
        "max_runtime_seconds": 60,
        "max_child_agents": 0,
        "max_delegation_depth": 0,
        "max_concurrent_tasks": 1,
    }
    values.update(overrides)
    return AgentBudgetLimits(**values)


def _setup_project(
    client: TestClient,
    *,
    host: str,
    ports: list[int],
    methods: list[str],
    restrictions: dict[str, Any] | None = None,
    name: str = "Capabilities Lab",
) -> str:
    created = client.post(
        "/api/projects",
        json={
            "name": name,
            "restrictions": restrictions or {},
            "default_recon_approval_policy": "consequential",
        },
    )
    assert created.status_code == 201
    project_id: str = created.json()["id"]
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            "authorizer": "Jane Doe",
            "approval_reference": "CAP-1",
            "authorized_targets": [f"{host}/32"],
        },
    )
    assert auth.status_code == 200
    rule = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "allow",
            "target_type": "ip",
            "target_value": host,
            "ports": ports,
            "protocols": ["tcp"],
            "methods": methods,
            "confirm": True,
        },
    )
    assert rule.status_code == 201
    return project_id


def _request_tool(
    capability_id: str,
    method: str,
    *,
    target: str = "127.0.0.1",
    port: int = 80,
    protocol: str = "tcp",
    parameters: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "action_type": "request_tool",
        "capability_id": capability_id,
        "method": method,
        "target": target,
        "port": port,
        "protocol": protocol,
        "parameters": parameters or {},
    }


def _finish() -> dict[str, Any]:
    return {
        "action_type": "finish",
        "outcome": "completed",
        "reason": "objective_satisfied",
        "summary": "Work complete.",
    }


def _ensure_definition(definition_id: str, capabilities: list[str]) -> None:
    if AGENT_REGISTRY.get_definition(definition_id) is not None:
        return
    AGENT_REGISTRY.register_definition(
        AgentDefinitionSpec(
            id=definition_id,
            display_name=definition_id,
            description="Test agent definition.",
            allowed_capabilities=capabilities,
            allowed_actions=[
                ActionType.REQUEST_TOOL,
                ActionType.ASK_HUMAN,
                ActionType.FINISH,
            ],
            allow_delegation=False,
        )
    )


def _actions(session: Session, project_id: str) -> list[str]:
    return [
        event.action for event in list_audit_events(session, project_id=project_id)
    ]


def test_capability_catalog_covers_domains_and_gateway_methods(client: TestClient) -> None:
    manifests = capability_service.list_capabilities()
    by_id = {item.id: item for item in manifests}
    assert {item.domain for item in manifests} == set(CapabilityDomain)
    covered_methods: dict[str, str] = {}
    for manifest in manifests:
        for method in manifest.tool_methods:
            assert method not in covered_methods
            covered_methods[method] = manifest.id
    implemented_methods = {
        name
        for name, spec in TOOL_SPECS.items()
        if spec.implemented and get_adapter(name) is not None
    }
    assert set(covered_methods) == implemented_methods
    for method, capability_id in covered_methods.items():
        spec = TOOL_SPECS[method]
        manifest = by_id[capability_id]
        assert manifest.risk_tier == int(spec.tier)
        assert manifest.produces_evidence is True
        assert "authorization_present" in manifest.preconditions
        assert "scope_allow" in manifest.preconditions
        if spec.requires_approval:
            assert manifest.approval_policy in (
                ApprovalPolicy.GATEWAY_PER_ACTION,
                ApprovalPolicy.EXPLOITATION_REQUEST_GATE,
            )
        else:
            assert manifest.approval_policy == ApprovalPolicy.NONE
    assert by_id["recon_passive"].execution_class == ExecutionClass.PASSIVE
    assert by_id["recon_active"].execution_class == ExecutionClass.ACTIVE
    assert by_id["recon_consequential"].risk_tier == 3
    assert by_id["recon_consequential"].approval_policy == ApprovalPolicy.GATEWAY_PER_ACTION
    assert by_id["exploitation_poc"].domain == CapabilityDomain.EXPLOITATION
    assert by_id["exploitation_poc"].approval_policy == (
        ApprovalPolicy.EXPLOITATION_REQUEST_GATE
    )
    assert "confirmed_validation_record" in by_id["exploitation_poc"].preconditions
    for domain in (
        CapabilityDomain.ANALYSIS,
        CapabilityDomain.RESEARCH,
        CapabilityDomain.VALIDATION,
        CapabilityDomain.EVIDENCE,
        CapabilityDomain.REPORTING,
    ):
        assert any(item.domain == domain for item in manifests)

    assert capability_service.resolve_tool_capability("recon_passive", "http_get").ok
    mismatch = capability_service.resolve_tool_capability("recon_passive", "nmap")
    assert not mismatch.ok
    assert mismatch.error_code == "method_not_in_capability"
    unknown = capability_service.resolve_tool_capability("missing_capability", "http_get")
    assert not unknown.ok
    assert unknown.error_code == "unknown_agent_capability"
    assert (
        capability_service.resolve_tool_capability(
            "exploitation_poc", "exploit_poc"
        ).ok
    )

    response = client.get("/api/agent-capabilities")
    assert response.status_code == 200
    payload = response.json()
    assert {item["domain"] for item in payload} == {domain.value for domain in CapabilityDomain}
    assert {item["id"] for item in payload} == set(by_id)
    assert any(
        item["id"] == "recon_passive" and "http_get" in item["tool_methods"]
        for item in payload
    )

    definition = AGENT_REGISTRY.get_definition("bounded_agent")
    assert definition is not None
    assert definition.allowed_capabilities == ["recon_passive"]


def test_tool_capability_success_persists_evidence_audit_and_compact_observation(
    client: TestClient, session: Session, settings: Settings
) -> None:
    with http_lab() as (host, port):
        project_id = _setup_project(
            client,
            host=host,
            ports=[port],
            methods=["http_get"],
            name="Success Lab",
        )
        provider = ScriptedProvider(
            [_request_tool("recon_passive", "http_get", target=host, port=port), _finish()]
        )
        agent_session = run_agent_loop(
            session,
            settings=settings,
            project_id=project_id,
            actor_id="tester",
            goal="Probe the authorized target.",
            budget_limits=_limits(),
            provider=provider,
        )
        assert agent_session.status == "completed"
        assert agent_session.outcome == "completed"
        assert agent_session.turn_count == 2
        actions = campaigns_service.list_actions(session, session_id=agent_session.id)
        assert [action.status for action in actions] == ["succeeded", "succeeded"]
        tool_action = actions[0]
        assert tool_action.tool_job_id is not None
        assert tool_action.approval_request_id is None
        jobs = job_service.list_jobs(session, project_id=project_id)
        assert len(jobs) == 1
        job = jobs[0]
        assert job.status == "succeeded"
        assert tool_action.tool_job_id == job.id
        evidences = list(
            session.scalars(select(Evidence).where(Evidence.project_id == project_id))
        )
        assert len(evidences) == 1
        evidence = evidences[0]
        assets = list(session.scalars(select(Asset).where(Asset.project_id == project_id)))
        services = list(
            session.scalars(select(Service).where(Service.project_id == project_id))
        )
        assert assets
        assert services
        observation = tool_action.result or {}
        assert observation["job_id"] == job.id
        assert observation["method"] == "http_get"
        assert observation["evidence"][0]["id"] == evidence.id
        assert observation["evidence"][0]["sha256"] == evidence.sha256
        assert evidence.id in observation["evidence"][0]["id"]
        assert observation["asset_ids"]
        assert observation["service_ids"]
        assert "recon" in observation
        assert "endpoint_count" in observation["recon"]
        summary = observation.get("summary")
        if isinstance(summary, dict):
            assert "body_preview" not in summary
            assert "headers" not in summary
        audit_actions = _actions(session, project_id)
        assert "agent.tool_completed" in audit_actions
        assert "job.succeeded" in audit_actions
        assert "agent.action" in audit_actions
        assert "agent.session_finished" in audit_actions


def test_capability_unknown_method_mismatch_and_definition_denials(
    client: TestClient, session: Session, settings: Settings
) -> None:
    created = client.post("/api/projects", json={"name": "Denial Lab"})
    assert created.status_code == 201
    project_id: str = created.json()["id"]

    _ensure_definition(
        "phase2_ghost_agent", ["recon_passive", "ghost_capability", "recon_active"]
    )
    provider = ScriptedProvider(
        [
            _request_tool("recon_passive", "nmap"),
            _request_tool("ghost_capability", "http_get"),
            _request_tool("recon_consequential", "vuln_scan"),
            _finish(),
        ]
    )
    agent_session = run_agent_loop(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        goal="Test capability denials.",
        agent_definition_id="phase2_ghost_agent",
        budget_limits=_limits(max_tool_calls=10),
        no_progress_threshold=5,
        provider=provider,
    )
    assert agent_session.status == "completed"
    actions = campaigns_service.list_actions(session, session_id=agent_session.id)
    assert [action.status for action in actions] == [
        "denied",
        "denied",
        "denied",
        "succeeded",
    ]
    assert "method_not_in_capability" in (actions[0].error or "")
    assert "unknown_agent_capability" in (actions[1].error or "")
    assert "not allowed for this agent" in (actions[2].error or "")
    assert job_service.list_jobs(session, project_id=project_id) == []
    assert list(
        session.scalars(select(Evidence).where(Evidence.project_id == project_id))
    ) == []
    audit_actions = _actions(session, project_id)
    assert "agent.tool_denied" in audit_actions
    assert "tool.request_denied" not in audit_actions
    assert "job.submitted" not in audit_actions

    # Missing authorization is denied at the gateway; no job/evidence is created.
    provider_two = ScriptedProvider(
        [_request_tool("recon_passive", "http_get", port=1), _finish()]
    )
    second = run_agent_loop(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        goal="Policy denial without authorization.",
        agent_definition_id="bounded_agent",
        budget_limits=_limits(),
        provider=provider_two,
    )
    assert second.status == "completed"
    second_actions = campaigns_service.list_actions(session, session_id=second.id)
    assert second_actions[0].status == "denied"
    assert "policy_denied" in (second_actions[0].error or "")
    assert "missing_authorization" in (second_actions[0].error or "")
    assert job_service.list_jobs(session, project_id=project_id) == []
    assert list(
        session.scalars(select(Evidence).where(Evidence.project_id == project_id))
    ) == []


def test_tool_approval_pause_and_resume(
    client: TestClient, session: Session, settings: Settings
) -> None:
    _ensure_definition("phase2_approval_agent", ["recon_consequential"])
    with http_lab() as (host, port):
        project_id = _setup_project(
            client,
            host=host,
            ports=[port],
            methods=["vuln_scan"],
            name="Approval Lab",
        )
        provider = ScriptedProvider(
            [
                _request_tool(
                    "recon_consequential", "vuln_scan", target=host, port=port
                )
            ]
        )
        agent_session = run_agent_loop(
            session,
            settings=settings,
            project_id=project_id,
            actor_id="tester",
            goal="Request an approval-gated scan.",
            agent_definition_id="phase2_approval_agent",
            budget_limits=_limits(),
            provider=provider,
        )
        assert agent_session.status == "waiting_approval"
        assert agent_session.outcome is None
        assert agent_session.suspension_reason == "approval_required"
        assert agent_session.turn_count == 1
        actions = campaigns_service.list_actions(session, session_id=agent_session.id)
        assert len(actions) == 1
        action = actions[0]
        assert action.status == "suspended"
        assert action.tool_job_id is not None
        assert action.approval_request_id is not None
        job = session.get(Job, action.tool_job_id)
        assert job is not None
        assert job.status == "pending_approval"
        approval = session.get(ApprovalRequest, action.approval_request_id)
        assert approval is not None
        assert approval.status == "pending"
        assert list(
            session.scalars(select(Evidence).where(Evidence.project_id == project_id))
        ) == []
        audit_actions = _actions(session, project_id)
        assert "agent.tool_pending_approval" in audit_actions
        assert "approval.requested" in audit_actions
        assert "job.submitted" in audit_actions

        with pytest.raises(BroskiError) as exc_info:
            resume_agent_session(
                session,
                settings=settings,
                session_id=agent_session.id,
                actor_id="reviewer",
                provider=ScriptedProvider([_finish()]),
            )
        assert exc_info.value.code == "approval_pending"
        still_waiting = campaigns_service.get_session(session, agent_session.id)
        assert still_waiting.status == "waiting_approval"

        decided = job_service.decide_approval(
            session,
            actor_id="reviewer",
            approval_id=approval.id,
            approve=True,
            reason="approved for test",
        )
        assert decided.status == "approved"
        queued_job = session.get(Job, job.id)
        assert queued_job is not None
        assert queued_job.status == "queued"

        resume_provider = ScriptedProvider([_finish()])
        resumed = resume_agent_session(
            session,
            settings=settings,
            session_id=agent_session.id,
            actor_id="reviewer",
            provider=resume_provider,
        )
        assert resumed.status == "completed"
        assert resumed.outcome == "completed"
        assert resume_provider.calls == 1
        final_actions = campaigns_service.list_actions(
            session, session_id=agent_session.id
        )
        assert [item.status for item in final_actions] == ["succeeded", "succeeded"]
        settled = final_actions[0]
        assert settled.tool_job_id == job.id
        assert settled.approval_request_id == approval.id
        assert settled.result is not None
        assert settled.result["job_id"] == job.id
        assert settled.result["evidence"]
        finished_job = session.get(Job, job.id)
        assert finished_job is not None
        assert finished_job.status == "succeeded"
        evidences = list(
            session.scalars(select(Evidence).where(Evidence.project_id == project_id))
        )
        assert len(evidences) == 1
        audit_actions = _actions(session, project_id)
        assert "approval.approved" in audit_actions
        assert "job.succeeded" in audit_actions
        assert "agent.tool_completed" in audit_actions
        assert "agent.session_resumed" in audit_actions


def test_approval_denial_marks_action_denied_and_continues(
    client: TestClient, session: Session, settings: Settings
) -> None:
    _ensure_definition("phase2_approval_agent", ["recon_consequential"])
    with http_lab() as (host, port):
        project_id = _setup_project(
            client,
            host=host,
            ports=[port],
            methods=["vuln_scan"],
            name="Denied Approval Lab",
        )
        provider = ScriptedProvider(
            [
                _request_tool(
                    "recon_consequential", "vuln_scan", target=host, port=port
                )
            ]
        )
        agent_session = run_agent_loop(
            session,
            settings=settings,
            project_id=project_id,
            actor_id="tester",
            goal="Request an approval-gated scan.",
            agent_definition_id="phase2_approval_agent",
            budget_limits=_limits(),
            provider=provider,
        )
        actions = campaigns_service.list_actions(session, session_id=agent_session.id)
        approval_id = actions[0].approval_request_id
        assert approval_id is not None
        job_id = actions[0].tool_job_id
        assert job_id is not None
        job_service.decide_approval(
            session,
            actor_id="reviewer",
            approval_id=approval_id,
            approve=False,
            reason="not now",
        )
        resumed = resume_agent_session(
            session,
            settings=settings,
            session_id=agent_session.id,
            actor_id="reviewer",
            provider=ScriptedProvider([_finish()]),
        )
        assert resumed.status == "completed"
        final_actions = campaigns_service.list_actions(
            session, session_id=agent_session.id
        )
        assert final_actions[0].status == "denied"
        assert "Approval denied" in (final_actions[0].error or "")
        assert "not now" in (final_actions[0].error or "")
        job = session.get(Job, job_id)
        assert job is not None
        assert job.status == "denied"
        assert list(
            session.scalars(select(Evidence).where(Evidence.project_id == project_id))
        ) == []
        assert "approval.denied" in _actions(session, project_id)


def test_scope_revocation_between_approval_and_resume_denies_job(
    client: TestClient, session: Session, settings: Settings
) -> None:
    _ensure_definition("phase2_approval_agent", ["recon_consequential"])
    with http_lab() as (host, port):
        project_id = _setup_project(
            client,
            host=host,
            ports=[port],
            methods=["vuln_scan"],
            name="Scope Drift Lab",
        )
        provider = ScriptedProvider(
            [
                _request_tool(
                    "recon_consequential", "vuln_scan", target=host, port=port
                )
            ]
        )
        agent_session = run_agent_loop(
            session,
            settings=settings,
            project_id=project_id,
            actor_id="tester",
            goal="Request then drift scope.",
            agent_definition_id="phase2_approval_agent",
            budget_limits=_limits(),
            provider=provider,
        )
        actions = campaigns_service.list_actions(session, session_id=agent_session.id)
        approval_id = actions[0].approval_request_id
        job_id = actions[0].tool_job_id
        assert approval_id is not None
        assert job_id is not None
        job_service.decide_approval(
            session,
            actor_id="reviewer",
            approval_id=approval_id,
            approve=True,
        )
        auth = session.scalars(
            select(AuthorizationRecord).where(
                AuthorizationRecord.project_id == project_id
            )
        ).one()
        session.delete(auth)
        session.commit()

        resumed = resume_agent_session(
            session,
            settings=settings,
            session_id=agent_session.id,
            actor_id="reviewer",
            provider=ScriptedProvider([_finish()]),
        )
        assert resumed.status == "completed"
        final_actions = campaigns_service.list_actions(
            session, session_id=agent_session.id
        )
        assert final_actions[0].status == "denied"
        error_text = final_actions[0].error or ""
        assert "missing_authorization" in error_text
        assert "policy" in error_text.lower()
        job = session.get(Job, job_id)
        assert job is not None
        assert job.status == "denied"
        assert list(
            session.scalars(select(Evidence).where(Evidence.project_id == project_id))
        ) == []
        audit_actions = _actions(session, project_id)
        assert "job.policy_recheck_denied" in audit_actions


def test_project_budget_caps_agent_tool_submission_successfully_audited(
    client: TestClient, session: Session, settings: Settings
) -> None:
    with http_lab() as (host, port_one), http_lab() as (_, port_two):
        project_id = _setup_project(
            client,
            host=host,
            ports=[port_one, port_two],
            methods=["http_get"],
            restrictions={"max_steps": 1},
            name="Project Budget Lab",
        )
        provider = ScriptedProvider(
            [
                _request_tool(
                    "recon_passive", "http_get", target=host, port=port_one
                ),
                _request_tool(
                    "recon_passive", "http_get", target=host, port=port_two
                ),
                _finish(),
            ]
        )
        agent_session = run_agent_loop(
            session,
            settings=settings,
            project_id=project_id,
            actor_id="tester",
            goal="Respect the project job cap.",
            budget_limits=_limits(max_tool_calls=3),
            no_progress_threshold=5,
            provider=provider,
        )
        assert agent_session.status == "completed"
        actions = campaigns_service.list_actions(session, session_id=agent_session.id)
        assert [action.status for action in actions] == [
            "succeeded",
            "denied",
            "succeeded",
        ]
        assert "step_budget_exceeded" in (actions[1].error or "")
        assert "step_budget_exceeded" in (actions[1].result or {}).get("details", {}).get(
            "code", ""
        )
        jobs = job_service.list_jobs(session, project_id=project_id)
        assert len(jobs) == 1
        assert jobs[0].status == "succeeded"
        evidences = list(
            session.scalars(select(Evidence).where(Evidence.project_id == project_id))
        )
        assert len(evidences) == 1
        audit_actions = _actions(session, project_id)
        assert "agent.tool_denied" in audit_actions
        assert "tool.request_denied" in audit_actions

class FakePlanToolProvider(LLMProvider):
    name = "fake-plan-tool"
    model = "fake-plan-tool-model"

    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self.calls = 0

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        self.calls += 1
        system_text = system or ""
        if "Master Assessment Orchestrator" in system_text:
            text = json.dumps(
                {
                    "tasks": [
                        {
                            "task_type": "agent_loop",
                            "parameters": {
                                "goal": "Run approval-gated tool step",
                                "agent_id": "phase2_approval_agent",
                                "max_turns": 3,
                                "max_tool_calls": 2,
                            },
                        }
                    ]
                }
            )
        else:
            text = json.dumps(
                _request_tool(
                    "recon_consequential",
                    "vuln_scan",
                    target=self.host,
                    port=self.port,
                )
            )
        return LLMResponse(
            text=text,
            provider=self.name,
            model=self.model,
            usage={"total_tokens": 8},
        )


def test_plan_agent_loop_waits_for_tool_approval_then_resumes(
    client: TestClient, session: Session, settings: Settings
) -> None:
    _ensure_definition("phase2_approval_agent", ["recon_consequential"])
    with http_lab() as (host, port):
        project_id = _setup_project(
            client,
            host=host,
            ports=[port],
            methods=["vuln_scan"],
            name="Plan Approval Lab",
        )
        provider = FakePlanToolProvider(host, port)
        plan = create_assessment_plan(
            session,
            settings=settings,
            project_id=project_id,
            actor_id="tester",
            objective="Plan approval pause",
            max_tasks=1,
            allow_recon_loop=False,
            background=False,
            provider=provider,
        )
        assert plan.status == "awaiting_approval"
        task = plan.tasks[0]
        assert task.status == "awaiting_approval"
        assert task.agent_session_id is not None
        agent_session = campaigns_service.get_session(session, task.agent_session_id)
        assert agent_session.status == "waiting_approval"
        actions = campaigns_service.list_actions(session, session_id=agent_session.id)
        approval_id = actions[0].approval_request_id
        job_id = actions[0].tool_job_id
        assert approval_id is not None
        assert job_id is not None

        with pytest.raises(BroskiError) as exc_info:
            resume_assessment_plan(
                session,
                settings=settings,
                plan_id=plan.id,
                actor_id="reviewer",
                provider=ScriptedProvider([_finish()]),
            )
        assert exc_info.value.code == "approval_pending"
        assert (
            campaigns_service.get_campaign(session, agent_session.campaign_id).status
            == "active"
        )

        job_service.decide_approval(
            session,
            actor_id="reviewer",
            approval_id=approval_id,
            approve=True,
            reason="approved plan tool",
        )
        resumed = resume_assessment_plan(
            session,
            settings=settings,
            plan_id=plan.id,
            actor_id="reviewer",
            provider=ScriptedProvider([_finish()]),
        )
        assert resumed.status == "completed"
        completed_task = resumed.tasks[0]
        assert completed_task.status == "completed"
        assert completed_task.agent_session_id == agent_session.id
        final_session = campaigns_service.get_session(session, agent_session.id)
        assert final_session.status == "completed"
        job = session.get(Job, job_id)
        assert job is not None
        assert job.status == "succeeded"
        evidences = list(
            session.scalars(select(Evidence).where(Evidence.project_id == project_id))
        )
        assert len(evidences) == 1

def test_approval_resume_respects_deadline_budget_check(
    client: TestClient, session: Session, settings: Settings
) -> None:
    _ensure_definition("phase2_approval_agent", ["recon_consequential"])
    with http_lab() as (host, port):
        project_id = _setup_project(
            client,
            host=host,
            ports=[port],
            methods=["vuln_scan"],
            name="Deadline Resume Lab",
        )
        provider = ScriptedProvider(
            [
                _request_tool(
                    "recon_consequential", "vuln_scan", target=host, port=port
                )
            ]
        )
        agent_session = run_agent_loop(
            session,
            settings=settings,
            project_id=project_id,
            actor_id="tester",
            goal="Approval then deadline at resume.",
            agent_definition_id="phase2_approval_agent",
            budget_limits=_limits(max_runtime_seconds=60),
            provider=provider,
        )
        actions = campaigns_service.list_actions(session, session_id=agent_session.id)
        approval_id = actions[0].approval_request_id
        job_id = actions[0].tool_job_id
        assert approval_id is not None
        assert job_id is not None
        job_service.decide_approval(
            session,
            actor_id="reviewer",
            approval_id=approval_id,
            approve=True,
        )
        grant = budgets_service.get_session_grant(session, agent_session.id)
        grant.max_runtime_seconds = 1
        stored = campaigns_service.get_session(session, agent_session.id)
        stored.started_at = (campaigns_service.utcnow() - timedelta(seconds=5))
        session.commit()

        resume_provider = ScriptedProvider([_finish()])
        resumed = resume_agent_session(
            session,
            settings=settings,
            session_id=agent_session.id,
            actor_id="reviewer",
            provider=resume_provider,
        )
        assert resumed.status == "terminated"
        assert resumed.termination_reason == "deadline_exceeded"
        assert resume_provider.calls == 0
        job = session.get(Job, job_id)
        assert job is not None
        assert job.status == "denied"
        assert list(
            session.scalars(select(Evidence).where(Evidence.project_id == project_id))
        ) == []
        final_actions = campaigns_service.list_actions(
            session, session_id=agent_session.id
        )
        assert final_actions[0].status == "failed"
        assert "deadline_exceeded" in (final_actions[0].error or "")
        audit_actions = _actions(session, project_id)
        assert "job.policy_recheck_denied" in audit_actions

