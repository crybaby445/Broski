from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.agents.contracts import (
    SUPERVISOR_ACTION_SET,
    ActionType,
    AgentBudgetLimits,
    AgentDefinitionSpec,
    OutcomeReason,
)
from broski.agents.master import (
    create_assessment_plan,
    list_plan_task_types,
    resume_assessment_plan,
    validate_plan_task,
)
from broski.agents.providers.base import (
    LLMMessage,
    LLMProvider,
    LLMProviderError,
    LLMResponse,
)
from broski.agents.registry import AGENT_REGISTRY
from broski.agents.runtime import (
    ActionHandlerContext,
    ActionHandlerResult,
    resume_agent_session,
    run_agent_loop,
)
from broski.core.config import Settings
from broski.core.errors import BroskiError, ValidationError
from broski.db.models import (
    AgentActionRecord,
    AgentBudgetReservation,
    AgentCampaign,
    AgentSession,
    AuditEvent,
)
from broski.domain import agent_budgets as budgets_service
from broski.domain import agent_campaigns as campaigns_service
from broski.domain import inventory as inventory_service
from broski.domain import projects as project_service
from broski.domain.audit import list_audit_events
from broski.domain.entity_links import create_entity_link, list_entity_links


class ScriptedProvider(LLMProvider):
    name = "scripted"
    model = "scripted-model"

    def __init__(
        self,
        responses: list[dict[str, Any] | str | Exception],
        *,
        usage: dict[str, Any] | None = None,
    ) -> None:
        self._responses = list(responses)
        self.usage = dict(usage or {"total_tokens": 10})
        self.calls = 0
        self.systems: list[str] = []
        self.user_payloads: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        self.calls += 1
        self.systems.append(system or "")
        self.user_payloads.append(json.loads(messages[0].content))
        if not self._responses:
            raise AssertionError("provider called more times than scripted")
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        text = item if isinstance(item, str) else json.dumps(item)
        return LLMResponse(
            text=text,
            provider=self.name,
            model=self.model,
            usage=dict(self.usage),
        )


class FakePlanAndAgentProvider(LLMProvider):
    name = "fake-plan-agent"
    model = "fake-plan-agent-model"

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        system_text = system or ""
        self.calls.append((system_text[:80], messages[0].content[:120]))
        if "Master Assessment Orchestrator" in system_text:
            return LLMResponse(
                text=json.dumps(
                    {
                        "tasks": [
                            {
                                "task_type": "agent_loop",
                                "parameters": {
                                    "goal": "Complete the bounded plan task",
                                    "max_turns": 2,
                                },
                            }
                        ]
                    }
                ),
                provider=self.name,
                model=self.model,
                usage={"total_tokens": 6},
            )
        if "bounded agent runtime" in system_text:
            return LLMResponse(
                text=json.dumps(
                    {
                        "action_type": "finish",
                        "outcome": "completed",
                        "reason": "objective_satisfied",
                        "summary": "Completed the bounded goal.",
                    }
                ),
                provider=self.name,
                model=self.model,
                usage={"total_tokens": 6},
            )
        return LLMResponse(
            text="Fake narrative",
            provider=self.name,
            model=self.model,
            usage={"total_tokens": 6},
        )


def _project(session: Session, name: str = "Agent Runtime Lab") -> str:
    project = project_service.create_project(session, actor_id="tester", name=name)
    session.commit()
    return project.id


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


def _finish_action(summary: str = "Goal met.") -> dict[str, Any]:
    return {
        "action_type": "finish",
        "outcome": "completed",
        "reason": "objective_satisfied",
        "summary": summary,
    }


def _ensure_tool_agent_definition() -> None:
    if AGENT_REGISTRY.get_definition("phase1_tool_agent") is not None:
        return
    AGENT_REGISTRY.register_definition(
        AgentDefinitionSpec(
            id="phase1_tool_agent",
            display_name="Phase 1 Tool Agent",
            description="Test agent with one capability.",
            allowed_capabilities=["recon_passive"],
            allowed_actions=[
                ActionType.REQUEST_TOOL,
                ActionType.UPDATE_CAMPAIGN_STATE,
                ActionType.ASK_HUMAN,
                ActionType.FINISH,
            ],
            allow_delegation=False,
        )
    )


def _tool_request(target: str) -> dict[str, Any]:
    return {
        "action_type": "request_tool",
        "capability_id": "recon_passive",
        "method": "http_get",
        "target": target,
        "port": 80,
        "protocol": "tcp",
        "parameters": {},
    }


def _session_state(session: Session, session_id: str) -> AgentSession:
    session.expire_all()
    return campaigns_service.get_session(session, session_id)


def test_agent_loop_completes_with_state_update_and_records_budget_and_audit(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session)
    provider = ScriptedProvider(
        [
            {
                "action_type": "update_campaign_state",
                "updates": {
                    "hypotheses": [
                        {
                            "id": "h-1",
                            "text": "Exposed web service is likely",
                            "fingerprint": "fp-1",
                        }
                    ]
                },
            },
            _finish_action(),
        ]
    )
    agent_session = run_agent_loop(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        goal="Assess the authorized target.",
        budget_limits=_limits(),
        provider=provider,
    )
    assert agent_session.status == "completed"
    assert agent_session.outcome == "completed"
    assert agent_session.termination_reason == "objective_satisfied"
    assert agent_session.turn_count == 2
    assert agent_session.action_count == 2
    assert agent_session.llm_calls == 2
    assert agent_session.llm_total_tokens == 20
    assert agent_session.result_summary["summary"] == "Goal met."

    actions = campaigns_service.list_actions(session, session_id=agent_session.id)
    assert [action.action_type for action in actions] == [
        "update_campaign_state",
        "finish",
    ]
    assert [action.status for action in actions] == ["succeeded", "succeeded"]
    assert actions[0].progress_delta is not None
    assert actions[0].progress_delta["progress"] is True

    campaign = campaigns_service.get_campaign(session, agent_session.campaign_id)
    assert campaign.status == "completed"
    assert campaign.outcome == "completed"
    assert campaign.state_version == 1
    assert campaign.state["hypotheses"][0]["fingerprint"] == "fp-1"

    session_grant = budgets_service.get_session_grant(session, agent_session.id)
    campaign_grant = budgets_service.get_campaign_grant(session, campaign.id)
    session_summary = budgets_service.grant_usage_summary(session, grant=session_grant)
    campaign_summary = budgets_service.grant_usage_summary(session, grant=campaign_grant)
    assert session_summary["turns"]["used"] == 2
    assert session_summary["tokens"]["used"] == 20
    assert session_summary["tokens"]["reserved"] == 0
    assert campaign_summary["turns"]["used"] == 2
    assert campaign_summary["tokens"]["used"] == 20

    user_payload = provider.user_payloads[0]
    assert user_payload["campaign"]["objective"] == "Assess the authorized target."
    assert user_payload["allowed_actions"] == [
        "request_tool",
        "update_campaign_state",
        "ask_human",
        "finish",
    ]
    assert "bounded agent runtime" in provider.systems[0]
    audit_actions = [
        event.action
        for event in list_audit_events(session, project_id=project_id)
    ]
    assert "agent.campaign_created" in audit_actions
    assert "agent.session_created" in audit_actions
    assert "agent.session_claimed" in audit_actions
    assert "agent.action" in audit_actions
    assert "agent.session_finished" in audit_actions
    assert "agent.campaign_finished" in audit_actions


def test_invalid_provider_output_is_recorded_and_no_progress_terminates(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session)
    provider = ScriptedProvider(["not a json action", "still-not-json"])
    agent_session = run_agent_loop(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        goal="Handle invalid output.",
        budget_limits=_limits(max_turns=5),
        no_progress_threshold=2,
        provider=provider,
    )
    assert agent_session.status == "terminated"
    assert agent_session.outcome == "terminated"
    assert agent_session.termination_reason == "no_progress"
    assert provider.calls == 2
    actions = campaigns_service.list_actions(session, session_id=agent_session.id)
    assert len(actions) == 2
    assert all(action.action_type == "invalid" for action in actions)
    assert all(action.status == "invalid" for action in actions)


def test_duplicate_tool_requests_are_blocked_and_trigger_no_progress(
    session: Session, settings: Settings
) -> None:
    _ensure_tool_agent_definition()
    project_id = _project(session)
    handler_calls = {"count": 0}

    def handler(_context: ActionHandlerContext) -> ActionHandlerResult:
        handler_calls["count"] += 1
        return ActionHandlerResult(status="succeeded", result={"ok": True})

    provider = ScriptedProvider([_tool_request("asset-1"), _tool_request("asset-1")])
    agent_session = run_agent_loop(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        goal="Duplicate tool requests",
        agent_definition_id="phase1_tool_agent",
        budget_limits=_limits(max_tool_calls=4),
        no_progress_threshold=2,
        provider=provider,
        action_handlers={ActionType.REQUEST_TOOL: handler},
    )
    assert handler_calls["count"] == 1
    assert provider.calls == 2
    assert agent_session.status == "terminated"
    assert agent_session.termination_reason == "no_progress"
    actions = campaigns_service.list_actions(session, session_id=agent_session.id)
    assert [action.status for action in actions] == ["succeeded", "duplicate"]
    assert actions[1].error is not None
    assert "Duplicate action fingerprint" in actions[1].error


def test_tool_call_budget_exhaustion_terminates_and_preserves_progress(
    session: Session, settings: Settings
) -> None:
    _ensure_tool_agent_definition()
    project_id = _project(session)
    handler_calls = {"count": 0}

    def handler(context: ActionHandlerContext) -> ActionHandlerResult:
        target = getattr(context.action, "target", "x")
        inventory_service.upsert_asset(
            context.db,
            project_id=context.campaign.project_id,
            identifier=str(target),
            kind="domain",
        )
        handler_calls["count"] += 1
        return ActionHandlerResult(status="succeeded", result={"observed": target})

    provider = ScriptedProvider(
        [_tool_request("asset-1"), _tool_request("asset-2"), _tool_request("asset-3")]
    )
    agent_session = run_agent_loop(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        goal="Tool budget test",
        agent_definition_id="phase1_tool_agent",
        budget_limits=_limits(max_tool_calls=2),
        no_progress_threshold=5,
        provider=provider,
        action_handlers={ActionType.REQUEST_TOOL: handler},
    )
    assert agent_session.status == "terminated"
    assert agent_session.termination_reason == "tool_call_limit_exceeded"
    assert handler_calls["count"] == 2
    actions = campaigns_service.list_actions(session, session_id=agent_session.id)
    assert [action.status for action in actions] == ["succeeded", "succeeded", "denied"]
    assert actions[2].error is not None
    assert "tool_calls" in actions[2].error
    grant = budgets_service.get_session_grant(session, agent_session.id)
    summary = budgets_service.grant_usage_summary(session, grant=grant)
    assert summary["tool_calls"]["used"] == 2
    assert summary["tool_calls"]["remaining"] == 0


def test_turn_budget_exhaustion_stops_before_extra_provider_call(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session)
    provider = ScriptedProvider(
        [
            {
                "action_type": "update_campaign_state",
                "updates": {
                    "hypotheses": [
                        {"id": "h-1", "text": "Goal A", "fingerprint": "fp-1"}
                    ]
                },
            },
            _finish_action(),
        ]
    )
    agent_session = run_agent_loop(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        goal="Turn budget test",
        budget_limits=_limits(max_turns=1),
        provider=provider,
    )
    assert provider.calls == 1
    assert agent_session.status == "terminated"
    assert agent_session.termination_reason == "turn_limit_exceeded"
    assert len(campaigns_service.list_actions(session, session_id=agent_session.id)) == 1


def test_token_budget_exhaustion_terminates_budget_exhausted(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session)
    provider = ScriptedProvider(
        [
            {
                "action_type": "update_campaign_state",
                "updates": {
                    "hypotheses": [
                        {"id": "h-1", "text": "Goal A", "fingerprint": "fp-1"}
                    ]
                },
            },
            _finish_action(),
        ],
        usage={"total_tokens": 12},
    )
    agent_session = run_agent_loop(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        goal="Token budget test",
        budget_limits=_limits(max_tokens=10),
        provider=provider,
    )
    assert provider.calls == 1
    assert agent_session.status == "terminated"
    assert agent_session.termination_reason == "budget_exhausted"
    grant = budgets_service.get_session_grant(session, agent_session.id)
    summary = budgets_service.grant_usage_summary(session, grant=grant)
    assert summary["tokens"]["used"] == 12
    assert summary["tokens"]["reserved"] == 0
    assert summary["tokens"]["remaining"] == -2


def test_runtime_deadline_and_precondition_termination_reasons(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session)
    deadline_provider = ScriptedProvider([_finish_action()])
    deadline_session = run_agent_loop(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        goal="Runtime deadline",
        budget_limits=_limits(max_runtime_seconds=0),
        provider=deadline_provider,
    )
    assert deadline_session.status == "terminated"
    assert deadline_session.termination_reason == "deadline_exceeded"
    assert deadline_session.turn_count == 0
    assert deadline_provider.calls == 0

    for reason in (OutcomeReason.SCOPE_REVOKED, OutcomeReason.AUTHORIZATION_REVOKED):
        provider = ScriptedProvider([_finish_action()])
        agent_session = run_agent_loop(
            session,
            settings=settings,
            project_id=project_id,
            actor_id="tester",
            goal="Precondition revoked",
            budget_limits=_limits(),
            provider=provider,
            precondition_check=lambda _db, _c, _s, _now, reason=reason: reason,
        )
        assert agent_session.status == "terminated"
        assert agent_session.termination_reason == reason.value
        assert provider.calls == 0


def test_deterministic_fallback_without_provider_blocks_session(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session)
    agent_session = run_agent_loop(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        goal="No provider fallback",
        budget_limits=_limits(),
        provider=None,
    )
    assert agent_session.status == "blocked"
    assert agent_session.outcome == "blocked"
    assert agent_session.termination_reason == "insufficient_evidence"
    assert agent_session.turn_count == 1
    actions = campaigns_service.list_actions(session, session_id=agent_session.id)
    assert len(actions) == 1
    assert actions[0].action_type == "finish"
    assert actions[0].status == "succeeded"
    campaign = campaigns_service.get_campaign(session, agent_session.campaign_id)
    assert campaign.status == "blocked"


def test_provider_error_fails_session_and_releases_token_reservation(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session)
    provider = ScriptedProvider([LLMProviderError("provider unavailable")])
    agent_session = run_agent_loop(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        goal="Provider error",
        budget_limits=_limits(),
        provider=provider,
    )
    assert agent_session.status == "failed"
    assert agent_session.outcome == "failed"
    assert agent_session.termination_reason == "execution_error"
    assert agent_session.error is not None
    assert "provider unavailable" in agent_session.error
    actions = campaigns_service.list_actions(session, session_id=agent_session.id)
    assert len(actions) == 1
    assert actions[0].action_type == "llm_error"
    assert actions[0].status == "failed"
    grant = budgets_service.get_session_grant(session, agent_session.id)
    summary = budgets_service.grant_usage_summary(session, grant=grant)
    assert summary["tokens"]["reserved"] == 0
    assert summary["tokens"]["used"] == 0


def test_action_handler_exception_fails_session_and_releases_tool_reservation(
    session: Session, settings: Settings
) -> None:
    _ensure_tool_agent_definition()
    project_id = _project(session)

    def handler(_context: ActionHandlerContext) -> ActionHandlerResult:
        raise RuntimeError("boom")

    provider = ScriptedProvider([_tool_request("asset-1")])
    agent_session = run_agent_loop(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        goal="Handler exception",
        agent_definition_id="phase1_tool_agent",
        budget_limits=_limits(),
        provider=provider,
        action_handlers={ActionType.REQUEST_TOOL: handler},
    )
    assert agent_session.status == "failed"
    assert agent_session.termination_reason == "execution_error"
    assert agent_session.error is not None
    assert "boom" in agent_session.error
    actions = campaigns_service.list_actions(session, session_id=agent_session.id)
    assert actions[0].status == "failed"
    grant = budgets_service.get_session_grant(session, agent_session.id)
    summary = budgets_service.grant_usage_summary(session, grant=grant)
    assert summary["tool_calls"]["used"] == 0
    assert summary["tool_calls"]["reserved"] == 0


def test_ask_human_suspends_and_resume_completes(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session)
    provider = ScriptedProvider(
        [{"action_type": "ask_human", "question": "Proceed with passive checks?"}]
    )
    agent_session = run_agent_loop(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        goal="Ask human then finish",
        budget_limits=_limits(),
        provider=provider,
    )
    assert agent_session.status == "waiting_human"
    assert agent_session.outcome is None
    assert agent_session.suspension_reason == "needs_human"
    actions = campaigns_service.list_actions(session, session_id=agent_session.id)
    assert actions[0].status == "suspended"
    assert actions[0].result is not None
    assert actions[0].result["question"] == "Proceed with passive checks?"

    resume_provider = ScriptedProvider([_finish_action("Resumed and done.")])
    resumed = resume_agent_session(
        session,
        settings=settings,
        session_id=agent_session.id,
        actor_id="tester",
        provider=resume_provider,
        human_response="Yes, proceed.",
    )
    assert resumed.status == "completed"
    assert resumed.outcome == "completed"
    assert resume_provider.user_payloads[0]["session"]["human_response"] == (
        "Yes, proceed."
    )
    audit_actions = [
        event.action
        for event in list_audit_events(session, project_id=project_id)
    ]
    assert "agent.session_resumed" in audit_actions


def test_no_progress_pause_policy_suspends_for_human(
    session: Session, settings: Settings
) -> None:
    _ensure_tool_agent_definition()
    project_id = _project(session)

    def handler(_context: ActionHandlerContext) -> ActionHandlerResult:
        return ActionHandlerResult(status="succeeded", result={"unchanged": True})

    provider = ScriptedProvider([_tool_request("asset-1"), _finish_action()])
    agent_session = run_agent_loop(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        goal="Pause on no progress",
        agent_definition_id="phase1_tool_agent",
        budget_limits=_limits(),
        no_progress_threshold=1,
        no_progress_action="pause",
        provider=provider,
        action_handlers={ActionType.REQUEST_TOOL: handler},
    )
    assert agent_session.status == "waiting_human"
    assert agent_session.outcome is None
    assert agent_session.last_decision["decision"] == "pause"
    assert agent_session.last_decision["reason"] == "no_progress"
    actions = campaigns_service.list_actions(session, session_id=agent_session.id)
    assert actions[0].status == "succeeded"
    assert actions[0].progress_delta["streak"] == 1

    resume_provider = ScriptedProvider([_finish_action()])
    resumed = resume_agent_session(
        session,
        settings=settings,
        session_id=agent_session.id,
        actor_id="tester",
        provider=resume_provider,
        human_response="Try the direct finish.",
    )
    assert resumed.status == "completed"


def test_cancel_requested_is_honored_between_turns(
    session: Session, settings: Settings
) -> None:
    _ensure_tool_agent_definition()
    project_id = _project(session)

    def handler(context: ActionHandlerContext) -> ActionHandlerResult:
        context.agent_session.cancel_requested = True
        return ActionHandlerResult(status="succeeded", result={"cancel": True})

    provider = ScriptedProvider([_tool_request("asset-1"), _finish_action()])
    agent_session = run_agent_loop(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        goal="Cancel between turns",
        agent_definition_id="phase1_tool_agent",
        budget_limits=_limits(),
        no_progress_threshold=5,
        provider=provider,
        action_handlers={ActionType.REQUEST_TOOL: handler},
    )
    assert provider.calls == 1
    assert agent_session.status == "cancelled"
    assert agent_session.outcome == "cancelled"
    assert agent_session.termination_reason == "operator_cancelled"


def test_cancel_service_and_terminal_protection(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session)
    campaign = campaigns_service.create_campaign(
        session,
        project_id=project_id,
        actor_id="tester",
        objective="Cancel test",
        budget_limits=_limits(),
    )
    agent_session = campaigns_service.create_agent_session(
        session,
        campaign_id=campaign.id,
        actor_id="tester",
        agent_definition_id="bounded_agent",
        goal="Created session",
    )
    cancelled = campaigns_service.cancel_agent_session(
        session, session_id=agent_session.id, actor_id="operator"
    )
    assert cancelled.status == "cancelled"
    assert cancelled.outcome == "cancelled"
    assert cancelled.termination_reason == "operator_cancelled"
    with pytest.raises(BroskiError) as exc_info:
        campaigns_service.cancel_agent_session(
            session, session_id=agent_session.id, actor_id="operator"
        )
    assert exc_info.value.code == "agent_session_not_cancellable"


def test_claim_heartbeat_recover_and_requeue(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session)
    campaign = campaigns_service.create_campaign(
        session,
        project_id=project_id,
        actor_id="tester",
        objective="Lease test",
        budget_limits=_limits(),
    )
    created = [
        campaigns_service.create_agent_session(
            session,
            campaign_id=campaign.id,
            actor_id="tester",
            agent_definition_id="bounded_agent",
            goal=f"Session {index}",
        )
        for index in range(3)
    ]
    first = campaigns_service.claim_next_agent_session(
        session, worker_id="worker-1", lease_seconds=30
    )
    assert first is not None
    second = campaigns_service.claim_next_agent_session(
        session, worker_id="worker-2", lease_seconds=30
    )
    assert second is not None
    assert first.id != second.id
    assert first.status == "thinking"
    assert first.lease_owner == "worker-1"
    assert second.lease_owner == "worker-2"
    assert campaigns_service.heartbeat_agent_session(
        session, session_id=first.id, worker_id="worker-1"
    )
    assert not campaigns_service.heartbeat_agent_session(
        session, session_id=first.id, worker_id="wrong-worker"
    )
    with pytest.raises(BroskiError) as exc_info:
        campaigns_service.claim_agent_session(
            session, session_id=first.id, worker_id="worker-3"
        )
    assert exc_info.value.code == "agent_session_not_claimable"

    future = campaigns_service.utcnow() + timedelta(minutes=5)
    recovered = campaigns_service.recover_expired_agent_sessions(session, now=future)
    assert set(recovered) == {first.id, second.id}
    recovered_first = campaigns_service.get_session(session, first.id)
    assert recovered_first.status == "created"
    assert recovered_first.lease_owner is None
    assert created[2].id not in recovered


def test_budget_reservations_rollup_release_and_child_limit(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session)
    campaign = campaigns_service.create_campaign(
        session,
        project_id=project_id,
        actor_id="tester",
        objective="Budget test",
        budget_limits=_limits(max_tokens=100, max_turns=5),
    )
    first = campaigns_service.create_agent_session(
        session,
        campaign_id=campaign.id,
        actor_id="tester",
        agent_definition_id="bounded_agent",
        goal="Budget child",
        budget_limits=_limits(max_tokens=60, max_turns=3),
    )
    with pytest.raises(ValidationError) as exc_info:
        campaigns_service.create_agent_session(
            session,
            campaign_id=campaign.id,
            actor_id="tester",
            agent_definition_id="bounded_agent",
            goal="Too-large child",
            budget_limits=_limits(max_tokens=200, max_turns=3),
        )
    assert exc_info.value.code == "agent_budget_exceeds_parent"

    session_grant = budgets_service.get_session_grant(session, first.id)
    campaign_grant = budgets_service.get_campaign_grant(session, campaign.id)
    reservation = budgets_service.reserve_budget(
        session,
        grant_id=session_grant.id,
        dimension="tokens",
        amount=60,
        reason="test",
    )
    assert reservation.status == "active"
    session_summary = budgets_service.grant_usage_summary(session, grant=session_grant)
    campaign_summary = budgets_service.grant_usage_summary(session, grant=campaign_grant)
    assert session_summary["tokens"]["reserved"] == 60
    assert session_summary["tokens"]["remaining"] == 0
    assert campaign_summary["tokens"]["reserved"] == 60
    assert campaign_summary["tokens"]["remaining"] == 40

    budgets_service.release_reservation(session, reservation_id=reservation.id)
    session_summary = budgets_service.grant_usage_summary(session, grant=session_grant)
    assert session_summary["tokens"]["reserved"] == 0
    assert session_summary["tokens"]["remaining"] == 60

    reservation_two = budgets_service.reserve_budget(
        session,
        grant_id=session_grant.id,
        dimension="tokens",
        amount=60,
        reason="test-2",
    )
    budgets_service.consume_reservation(
        session, reservation_id=reservation_two.id, actual_amount=45, reason="test-2"
    )
    session_summary = budgets_service.grant_usage_summary(session, grant=session_grant)
    campaign_summary = budgets_service.grant_usage_summary(session, grant=campaign_grant)
    assert session_summary["tokens"]["used"] == 45
    assert session_summary["tokens"]["remaining"] == 15
    assert campaign_summary["tokens"]["used"] == 45
    assert campaign_summary["tokens"]["remaining"] == 55
    with pytest.raises(budgets_service.BudgetExceededError) as exc_info:
        budgets_service.reserve_budget(
            session,
            grant_id=session_grant.id,
            dimension="tokens",
            amount=60,
        )
    assert exc_info.value.remaining == 15


def test_entity_links_service_and_plan_agent_loop_task(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session)
    link = create_entity_link(
        session,
        project_id=project_id,
        from_type="finding",
        from_id="finding-1",
        relation="has_evidence",
        to_type="evidence",
        to_id="evidence-1",
        evidence_ids=["evidence-1"],
        confidence=0.8,
    )
    links = list_entity_links(session, project_id=project_id)
    assert [item.id for item in links] == [link.id]
    assert links[0].relation == "has_evidence"

    assert validate_plan_task("agent_loop", {"goal": "Bounded goal"}) == {
        "goal": "Bounded goal",
        "agent_id": "bounded_agent",
    }
    normalized = validate_plan_task(
        "agent_loop",
        {
            "goal": "Bounded goal",
            "agent_id": "bounded_agent",
            "max_turns": 2,
            "max_tool_calls": 1,
            "max_tokens": 100,
            "max_runtime_seconds": 30,
            "no_progress_threshold": 2,
            "no_progress_action": "pause",
        },
    )
    assert normalized["max_turns"] == 2
    assert normalized["no_progress_action"] == "pause"
    with pytest.raises(ValidationError):
        validate_plan_task("agent_loop", {})
    with pytest.raises(ValidationError):
        validate_plan_task("agent_loop", {"goal": "x", "unexpected": True})
    with pytest.raises(ValidationError):
        validate_plan_task("agent_loop", {"goal": "x", "agent_id": "missing_agent"})
    catalog = {item["task_type"] for item in list_plan_task_types()}
    assert "agent_loop" in catalog

    provider = FakePlanAndAgentProvider()
    plan = create_assessment_plan(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        objective="Run an agent loop task",
        max_tasks=1,
        allow_recon_loop=False,
        background=False,
        provider=provider,
    )
    assert plan.status == "completed"
    assert len(plan.tasks) == 1
    task = plan.tasks[0]
    assert task.task_type == "agent_loop"
    assert task.status == "completed"
    assert task.agent_session_id is not None
    assert task.error is None
    agent_session = campaigns_service.get_session(session, task.agent_session_id)
    assert agent_session.status == "completed"
    assert task.output_summary["outcome"] == "completed"
    assert task.output_summary["agent_session"]["id"] == agent_session.id
    assert "agent_loop" in {
        item["task_type"] for item in list_plan_task_types()
    }


class FakePlanAskHumanProvider(LLMProvider):
    name = "fake-plan-ask"
    model = "fake-plan-ask-model"

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        system_text = system or ""
        if "Master Assessment Orchestrator" in system_text:
            text = json.dumps(
                {
                    "tasks": [
                        {
                            "task_type": "agent_loop",
                            "parameters": {"goal": "Ask then complete"},
                        }
                    ]
                }
            )
        else:
            text = json.dumps(
                {"action_type": "ask_human", "question": "Continue?"}
            )
        return LLMResponse(
            text=text,
            provider=self.name,
            model=self.model,
            usage={"total_tokens": 5},
        )


def test_plan_agent_loop_awaiting_human_resumes_via_plan_resume(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session)
    plan = create_assessment_plan(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        objective="Plan with human pause",
        max_tasks=1,
        allow_recon_loop=False,
        background=False,
        provider=FakePlanAskHumanProvider(),
    )
    assert plan.status == "awaiting_approval"
    assert plan.tasks[0].status == "awaiting_approval"
    session_id = plan.tasks[0].agent_session_id
    assert session_id is not None
    paused = campaigns_service.get_session(session, session_id)
    assert paused.status == "waiting_human"

    resumed = resume_assessment_plan(
        session,
        settings=settings,
        plan_id=plan.id,
        actor_id="operator",
        provider=ScriptedProvider([_finish_action("Completed after human pause.")]),
    )
    assert resumed.status == "completed"
    task = resumed.tasks[0]
    assert task.status == "completed"
    agent_session = campaigns_service.get_session(session, task.agent_session_id or "")
    assert agent_session.status == "completed"


def test_supervisor_definition_is_coordination_only() -> None:
    definition = AGENT_REGISTRY.get_definition("supervisor")
    assert definition is not None
    assert set(definition.allowed_actions) == SUPERVISOR_ACTION_SET
    assert definition.is_coordination_only
    assert definition.allow_delegation is True
    assert definition.allowed_capabilities == []


def test_agent_runtime_tables_created_without_external_migrations(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session)
    campaign = campaigns_service.create_campaign(
        session,
        project_id=project_id,
        actor_id="tester",
        objective="Table smoke",
        budget_limits=_limits(),
    )
    assert isinstance(campaign, AgentCampaign)
    actions = session.scalars(select(AgentActionRecord)).all()
    assert actions == []
    reservations = session.scalars(select(AgentBudgetReservation)).all()
    assert reservations == []
    audit_events = session.scalars(select(AuditEvent)).all()
    assert audit_events
