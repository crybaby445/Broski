from __future__ import annotations

import json
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.agents.contracts import ActionType, AgentBudgetLimits, AgentDefinitionSpec
from broski.agents.providers.base import LLMMessage, LLMProvider, LLMResponse
from broski.agents.registry import AGENT_REGISTRY
from broski.agents.runtime import (
    resume_agent_session,
    run_agent_session,
)
from broski.core.config import Settings
from broski.core.errors import BroskiError, ValidationError
from broski.db.models import AgentBlackboardEntry, AgentMessageRecord
from broski.db.session import create_db_engine, create_session_factory
from broski.domain import agent_blackboard as blackboard_service
from broski.domain import agent_budgets as budgets_service
from broski.domain import agent_campaigns as campaigns_service
from broski.domain import agent_messages as messages_service
from broski.domain import projects as project_service
from broski.domain.audit import list_audit_events


class ScriptedProvider(LLMProvider):
    name = "scripted-messages"
    model = "scripted-messages-model"

    def __init__(self, responses: list[dict[str, Any] | str]) -> None:
        self._responses = list(responses)
        self.calls = 0
        self.user_payloads: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        self.calls += 1
        self.user_payloads.append(json.loads(messages[0].content))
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


def _limits(**overrides: Any) -> AgentBudgetLimits:
    values: dict[str, Any] = {
        "max_turns": 5,
        "max_tool_calls": 1,
        "max_tokens": 1000,
        "max_cost_micros": None,
        "max_runtime_seconds": 60,
        "max_child_agents": 2,
        "max_delegation_depth": 1,
        "max_concurrent_tasks": 2,
    }
    values.update(overrides)
    return AgentBudgetLimits(**values)


def _project(session: Session, name: str = "Messaging Lab") -> str:
    project = project_service.create_project(session, actor_id="tester", name=name)
    session.commit()
    return project.id


def _campaign(
    session: Session, project_id: str, *, limits: AgentBudgetLimits | None = None
) -> str:
    campaign = campaigns_service.create_campaign(
        session,
        project_id=project_id,
        actor_id="tester",
        objective="Messaging and coordination test",
        budget_limits=limits or _limits(),
    )
    return campaign.id


def _ensure_definition(
    definition_id: str,
    actions: list[ActionType],
    *,
    capabilities: list[str] | None = None,
    allow_delegation: bool = False,
) -> None:
    if AGENT_REGISTRY.get_definition(definition_id) is not None:
        return
    AGENT_REGISTRY.register_definition(
        AgentDefinitionSpec(
            id=definition_id,
            display_name=definition_id,
            description="Phase 3 test agent definition.",
            allowed_capabilities=capabilities or [],
            allowed_actions=actions,
            allow_delegation=allow_delegation,
        )
    )


def _finish() -> dict[str, Any]:
    return {
        "action_type": "finish",
        "outcome": "completed",
        "reason": "objective_satisfied",
        "summary": "Done.",
    }


def _delegate(
    target_agent_id: str = "bounded_agent",
    *,
    goal: str = "Child goal",
    correlation_id: str | None = None,
    context: dict[str, Any] | None = None,
    budget_grant: dict[str, Any] | None = None,
) -> dict[str, Any]:
    action: dict[str, Any] = {
        "action_type": "delegate",
        "target_agent_id": target_agent_id,
        "goal": goal,
    }
    if correlation_id is not None:
        action["correlation_id"] = correlation_id
    if context is not None:
        action["context"] = context
    if budget_grant is not None:
        action["budget_grant"] = budget_grant
    return action


def _await_result(
    *, target_session_id: str | None = None, correlation_id: str | None = None
) -> dict[str, Any]:
    action: dict[str, Any] = {"action_type": "await_result"}
    if target_session_id is not None:
        action["target_session_id"] = target_session_id
    if correlation_id is not None:
        action["correlation_id"] = correlation_id
    return action


def _send_message(
    *,
    to_session_id: str | None = None,
    to_agent_id: str | None = None,
    topic: str | None = None,
    kind: str = "status",
    payload: dict[str, Any] | None = None,
    correlation_id: str | None = None,
) -> dict[str, Any]:
    action: dict[str, Any] = {
        "action_type": "send_message",
        "kind": kind,
        "payload": payload or {},
    }
    if to_session_id is not None:
        action["to_session_id"] = to_session_id
    if to_agent_id is not None:
        action["to_agent_id"] = to_agent_id
    if topic is not None:
        action["topic"] = topic
    if correlation_id is not None:
        action["correlation_id"] = correlation_id
    return action


def _actions(session: Session, project_id: str) -> list[str]:
    return [event.action for event in list_audit_events(session, project_id=project_id)]


def test_message_service_send_claim_complete_idempotency_and_handoffs(
    session: Session,
) -> None:
    project_id = _project(session, "Message Service Lab")
    campaign_id = _campaign(session, project_id)
    sender = campaigns_service.create_agent_session(
        session,
        campaign_id=campaign_id,
        actor_id="tester",
        agent_definition_id="bounded_agent",
        goal="Sender",
    )
    recipient = campaigns_service.create_agent_session(
        session,
        campaign_id=campaign_id,
        actor_id="tester",
        agent_definition_id="bounded_agent",
        goal="Recipient",
    )
    message = messages_service.send_message(
        session,
        campaign_id=campaign_id,
        from_session_id=sender.id,
        to_session_id=recipient.id,
        kind="status",
        payload={"hello": "world"},
        correlation_id="corr-1",
        idempotency_key="idem-1",
        actor_id="tester",
    )
    assert message.status == "pending"
    duplicate = messages_service.send_message(
        session,
        campaign_id=campaign_id,
        from_session_id=sender.id,
        to_session_id=recipient.id,
        kind="status",
        payload={"hello": "different"},
        correlation_id="corr-1",
        idempotency_key="idem-1",
        actor_id="tester",
    )
    assert duplicate.id == message.id
    assert duplicate.payload == {"hello": "world"}
    assert len(messages_service.list_messages(session, campaign_id=campaign_id)) == 1

    claimed = messages_service.claim_pending_messages(
        session, session_id=recipient.id, actor_id="worker"
    )
    assert [item.id for item in claimed] == [message.id]
    assert claimed[0].status == "delivered"
    assert claimed[0].delivered_at is not None
    assert (
        messages_service.claim_pending_messages(
            session, session_id=recipient.id, actor_id="worker"
        )
        == []
    )
    completed = messages_service.complete_message(
        session, message_id=message.id, actor_id="worker"
    )
    assert completed.status == "processed"
    assert completed.processed_at is not None
    with pytest.raises(ValidationError) as exc_info:
        messages_service.complete_message(
            session, message_id=message.id, actor_id="worker"
        )
    assert exc_info.value.code == "message_not_completable"

    broadcast = messages_service.send_message(
        session,
        campaign_id=campaign_id,
        from_session_id=sender.id,
        to_agent_id="bounded_agent",
        kind="status",
        payload={"agent": "broadcast"},
        actor_id="tester",
    )
    assert broadcast.to_agent_id == "bounded_agent"
    assert messages_service.claim_pending_messages(
        session, to_agent_id="bounded_agent", actor_id="worker"
    )[0].id == broadcast.id
    topic_message = messages_service.send_message(
        session,
        campaign_id=campaign_id,
        from_session_id=sender.id,
        topic="shared.topic",
        kind="status",
        payload={"topic": "broadcast"},
        actor_id="tester",
    )
    assert messages_service.claim_pending_messages(
        session, topic="shared.topic", actor_id="worker"
    )[0].id == topic_message.id

    handoff_payloads = [
        {"kind": "recon_summary", "asset_count": 1},
        {"kind": "research_items", "item_count": 1},
        {"kind": "validation_verdicts", "record_ids": ["r-1"]},
        {"kind": "exploitation_candidates", "request_ids": ["e-1"]},
        {"kind": "report_input", "report_id": "rep-1"},
        {"kind": "evidence_summary", "evidence_ids": ["ev-1"]},
    ]
    for index, payload in enumerate(handoff_payloads):
        handoff = messages_service.send_handoff(
            session,
            campaign_id=campaign_id,
            from_session_id=sender.id,
            to_session_id=recipient.id,
            payload=payload,
            correlation_id=f"handoff-{index}",
            idempotency_key=f"handoff-{index}",
            actor_id="tester",
        )
        assert handoff.kind == "handoff"
        assert handoff.payload["kind"] == payload["kind"]
    with pytest.raises(ValidationError) as exc_info:
        messages_service.send_handoff(
            session,
            campaign_id=campaign_id,
            from_session_id=sender.id,
            to_session_id=recipient.id,
            payload={"kind": "unknown_handoff"},
            actor_id="tester",
        )
    assert exc_info.value.code == "invalid_handoff_payload"
    with pytest.raises(ValidationError) as exc_info:
        messages_service.send_message(
            session,
            campaign_id=campaign_id,
            from_session_id=sender.id,
            to_session_id=recipient.id,
            kind="handoff",
            payload={"bad": True},
            actor_id="tester",
        )
    assert exc_info.value.code == "invalid_handoff_payload"
    audit_actions = _actions(session, project_id)
    assert "agent.message_sent" in audit_actions
    assert "agent.message_delivered" in audit_actions
    assert "agent.message_processed" in audit_actions


def test_blackboard_versioning_conflicts_and_audit(session: Session) -> None:
    project_id = _project(session, "Blackboard Lab")
    campaign_id = _campaign(session, project_id)
    agent_session = campaigns_service.create_agent_session(
        session,
        campaign_id=campaign_id,
        actor_id="tester",
        agent_definition_id="bounded_agent",
        goal="Blackboard writer",
    )
    entry = blackboard_service.publish_blackboard(
        session,
        campaign_id=campaign_id,
        namespace="shared",
        key="plan",
        value={"steps": ["recon"]},
        expected_version=0,
        session_id=agent_session.id,
        actor_id="tester",
    )
    assert entry.version == 1
    stored = blackboard_service.get_blackboard_entry(
        session, campaign_id=campaign_id, namespace="shared", key="plan"
    )
    assert stored is not None
    assert stored.value == {"steps": ["recon"]}

    updated = blackboard_service.publish_blackboard(
        session,
        campaign_id=campaign_id,
        namespace="shared",
        key="plan",
        value={"steps": ["recon", "research"]},
        session_id=agent_session.id,
        actor_id="tester",
    )
    assert updated.version == 2
    with pytest.raises(BroskiError) as exc_info:
        blackboard_service.publish_blackboard(
            session,
            campaign_id=campaign_id,
            namespace="shared",
            key="plan",
            value={"steps": []},
            expected_version=1,
            actor_id="tester",
        )
    assert exc_info.value.code == "blackboard_version_conflict"
    assert exc_info.value.details == {
        "expected_version": 1,
        "current_version": 2,
        "namespace": "shared",
        "key": "plan",
    }
    third = blackboard_service.publish_blackboard(
        session,
        campaign_id=campaign_id,
        namespace="shared",
        key="plan",
        value={"steps": ["recon", "research", "validation"]},
        expected_version=2,
        actor_id="tester",
    )
    assert third.version == 3
    with pytest.raises(BroskiError) as exc_info:
        blackboard_service.publish_blackboard(
            session,
            campaign_id=campaign_id,
            namespace="shared",
            key="missing",
            value={},
            expected_version=2,
            actor_id="tester",
        )
    assert exc_info.value.code == "blackboard_version_conflict"
    entries = blackboard_service.list_blackboard_entries(
        session, campaign_id=campaign_id, namespace="shared"
    )
    assert [item.key for item in entries] == ["plan"]
    audit_actions = _actions(session, project_id)
    assert "agent.blackboard_created" in audit_actions
    assert "agent.blackboard_updated" in audit_actions


def test_runtime_update_blackboard_and_send_message_actions(
    session: Session, settings: Settings
) -> None:
    _ensure_definition(
        "phase3_comm_agent",
        [
            ActionType.UPDATE_BLACKBOARD,
            ActionType.SEND_MESSAGE,
            ActionType.FINISH,
        ],
    )
    project_id = _project(session, "Runtime Comm Lab")
    campaign = campaigns_service.create_campaign(
        session,
        project_id=project_id,
        actor_id="tester",
        objective="Runtime comm actions",
        budget_limits=_limits(),
    )
    sender = campaigns_service.create_agent_session(
        session,
        campaign_id=campaign.id,
        actor_id="tester",
        agent_definition_id="phase3_comm_agent",
        goal="Communicate findings",
    )
    recipient = campaigns_service.create_agent_session(
        session,
        campaign_id=campaign.id,
        actor_id="tester",
        agent_definition_id="bounded_agent",
        goal="Recipient",
    )
    provider = ScriptedProvider(
        [
            {
                "action_type": "update_blackboard",
                "namespace": "shared",
                "key": "notes",
                "value": {"step": 1},
            },
            _send_message(
                to_session_id=recipient.id,
                kind="handoff",
                payload={"kind": "recon_summary", "asset_count": 2, "summary": "2 assets"},
                correlation_id="comm-1",
            ),
            _send_message(
                to_session_id=recipient.id,
                kind="handoff",
                payload={"bad": "payload"},
            ),
            _finish(),
        ]
    )
    agent_session = run_agent_session(
        session,
        settings=settings,
        session_id=sender.id,
        actor_id="tester",
        provider=provider,
    )
    assert agent_session.status == "completed"
    actions = campaigns_service.list_actions(session, session_id=sender.id)
    assert [action.status for action in actions] == [
        "succeeded",
        "succeeded",
        "failed",
        "succeeded",
    ]
    assert actions[0].result is not None
    assert actions[0].result["version"] == 1
    assert actions[0].progress_delta is not None
    assert actions[0].progress_delta["progress"] is True
    assert "invalid_handoff_payload" in (actions[2].error or "")
    message_id = (actions[1].result or {}).get("message_id")
    assert isinstance(message_id, str)
    stored = messages_service.get_message(session, message_id)
    assert stored.to_session_id == recipient.id
    assert stored.kind == "handoff"
    assert stored.payload["kind"] == "recon_summary"
    entry = blackboard_service.get_blackboard_entry(
        session, campaign_id=campaign.id, namespace="shared", key="notes"
    )
    assert entry is not None
    assert entry.value == {"step": 1}
    claimed = messages_service.claim_pending_messages(
        session, session_id=recipient.id, actor_id="worker"
    )
    assert [item.id for item in claimed] == [message_id]
    audit_actions = _actions(session, project_id)
    assert "agent.blackboard_created" in audit_actions
    assert "agent.message_sent" in audit_actions
    assert "agent.message_delivered" in audit_actions


def test_delegate_await_child_result_wake_inbox_and_resume(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session, "Delegation Lab")
    campaign = campaigns_service.create_campaign(
        session,
        project_id=project_id,
        actor_id="tester",
        objective="Delegate and await result",
        budget_limits=_limits(
            max_child_agents=2,
            max_delegation_depth=1,
            max_concurrent_tasks=2,
        ),
    )
    parent = campaigns_service.create_agent_session(
        session,
        campaign_id=campaign.id,
        actor_id="tester",
        agent_definition_id="supervisor",
        goal="Coordinate child",
    )
    parent_provider = ScriptedProvider(
        [
            _delegate(
                "bounded_agent",
                goal="Child investigation",
                correlation_id="corr-child",
                context={"seed": "abc"},
                budget_grant={"max_turns": 2},
            ),
            _await_result(correlation_id="corr-child"),
        ]
    )
    parent_session = run_agent_session(
        session,
        settings=settings,
        session_id=parent.id,
        actor_id="tester",
        provider=parent_provider,
    )
    assert parent_session.status == "waiting_message"
    assert parent_session.outcome is None
    assert parent_session.suspension_reason == "waiting_message"
    assert parent_session.last_decision["wait_correlation_id"] == "corr-child"
    parent_actions = campaigns_service.list_actions(session, session_id=parent.id)
    assert [action.status for action in parent_actions] == ["succeeded", "suspended"]
    delegate_result = parent_actions[0].result or {}
    child_id = delegate_result.get("child_session_id")
    assert isinstance(child_id, str)
    assert delegate_result["correlation_id"] == "corr-child"
    child = campaigns_service.get_session(session, child_id)
    assert child.parent_session_id == parent.id
    child_grant = budgets_service.get_session_grant(session, child.id)
    assert child_grant.max_turns == 2
    delegate_messages = [
        item
        for item in messages_service.list_messages(session, campaign_id=campaign.id)
        if item.to_session_id == child.id and item.kind == "delegate"
    ]
    assert len(delegate_messages) == 1
    assert delegate_messages[0].payload["goal"] == "Child investigation"
    assert delegate_messages[0].payload["context"] == {"seed": "abc"}
    assert delegate_messages[0].correlation_id == "corr-child"
    parent_grant = budgets_service.get_session_grant(session, parent.id)
    parent_usage = budgets_service.grant_usage_summary(session, grant=parent_grant)
    assert parent_usage["child_agents"]["used"] == 1
    campaign_grant = budgets_service.get_campaign_grant(session, campaign.id)
    campaign_usage = budgets_service.grant_usage_summary(session, grant=campaign_grant)
    assert campaign_usage["child_agents"]["used"] == 1

    with pytest.raises(BroskiError) as exc_info:
        resume_agent_session(
            session,
            settings=settings,
            session_id=parent.id,
            actor_id="tester",
            provider=ScriptedProvider([_finish()]),
        )
    assert exc_info.value.code == "await_pending"
    assert (
        campaigns_service.get_session(session, parent.id).status == "waiting_message"
    )

    child_provider = ScriptedProvider(
        [
            {
                "action_type": "finish",
                "outcome": "completed",
                "reason": "objective_satisfied",
                "summary": "Child done.",
                "result": {"answer": 42},
            }
        ]
    )
    child_session = run_agent_session(
        session,
        settings=settings,
        session_id=child.id,
        actor_id="tester",
        provider=child_provider,
    )
    assert child_session.status == "completed"
    assert child_provider.user_payloads[0]["inbox"][0]["kind"] == "delegate"
    assert child_provider.user_payloads[0]["inbox"][0]["payload"]["goal"] == (
        "Child investigation"
    )
    refreshed_parent = campaigns_service.get_session(session, parent.id)
    assert refreshed_parent.status == "created"
    assert refreshed_parent.suspension_reason is None
    assert refreshed_parent.last_decision["woken_by_message_id"] is not None
    result_messages = [
        item
        for item in messages_service.list_messages(session, campaign_id=campaign.id)
        if item.to_session_id == parent.id and item.kind == "result"
    ]
    assert len(result_messages) == 1
    assert result_messages[0].status == "pending"
    assert result_messages[0].correlation_id == "corr-child"
    assert result_messages[0].payload["outcome"] == "completed"
    assert result_messages[0].payload["result_summary"]["result"] == {"answer": 42}

    parent_resume_provider = ScriptedProvider([_finish()])
    completed_parent = resume_agent_session(
        session,
        settings=settings,
        session_id=parent.id,
        actor_id="tester",
        provider=parent_resume_provider,
    )
    assert completed_parent.status == "completed"
    assert completed_parent.outcome == "completed"
    final_actions = campaigns_service.list_actions(session, session_id=parent.id)
    assert [action.status for action in final_actions] == [
        "succeeded",
        "succeeded",
        "succeeded",
    ]
    await_action = final_actions[1]
    assert await_action.result is not None
    assert await_action.result["kind"] == "result"
    assert await_action.result["payload"]["outcome"] == "completed"
    assert await_action.result["payload"]["result_summary"]["result"] == {"answer": 42}
    assert await_action.progress_delta is not None
    assert await_action.progress_delta["progress"] is True
    processed_result = messages_service.get_message(session, result_messages[0].id)
    assert processed_result.status == "processed"
    assert processed_result.processed_at is not None
    campaign_after = campaigns_service.get_campaign(session, campaign.id)
    assert campaign_after.status == "completed"
    assert campaign_after.outcome == "completed"
    audit_actions = _actions(session, project_id)
    assert "agent.message_sent" in audit_actions
    assert "agent.message_delivered" in audit_actions
    assert "agent.message_processed" in audit_actions
    assert "agent.session_woken" in audit_actions
    assert "agent.session_resumed" in audit_actions


def test_delegate_child_limit_and_depth_limit_terminations(
    session: Session, settings: Settings
) -> None:
    _ensure_definition(
        "phase3_child_agent",
        [ActionType.DELEGATE, ActionType.FINISH],
        allow_delegation=True,
    )
    project_id = _project(session, "Delegation Limits Lab")
    campaign = campaigns_service.create_campaign(
        session,
        project_id=project_id,
        actor_id="tester",
        objective="Child limit",
        budget_limits=_limits(
            max_child_agents=1,
            max_delegation_depth=1,
            max_concurrent_tasks=2,
        ),
    )
    parent = campaigns_service.create_agent_session(
        session,
        campaign_id=campaign.id,
        actor_id="tester",
        agent_definition_id="supervisor",
        goal="Delegate twice",
    )
    provider = ScriptedProvider(
        [
            _delegate("bounded_agent", goal="First child"),
            _delegate("bounded_agent", goal="Second child"),
            _finish(),
        ]
    )
    result = run_agent_session(
        session,
        settings=settings,
        session_id=parent.id,
        actor_id="tester",
        provider=provider,
    )
    assert result.status == "terminated"
    assert result.termination_reason == "child_limit_exceeded"
    actions = campaigns_service.list_actions(session, session_id=parent.id)
    assert [action.status for action in actions] == ["succeeded", "denied"]
    assert "child_agents" in (actions[1].error or "")
    sessions = campaigns_service.list_sessions(session, campaign_id=campaign.id)
    assert len(sessions) == 2

    campaign_two = campaigns_service.create_campaign(
        session,
        project_id=project_id,
        actor_id="tester",
        objective="Depth limit",
        budget_limits=_limits(
            max_child_agents=2,
            max_delegation_depth=1,
            max_concurrent_tasks=2,
        ),
    )
    root = campaigns_service.create_agent_session(
        session,
        campaign_id=campaign_two.id,
        actor_id="tester",
        agent_definition_id="supervisor",
        goal="Root delegate",
    )
    root_result = run_agent_session(
        session,
        settings=settings,
        session_id=root.id,
        actor_id="tester",
        provider=ScriptedProvider(
            [_delegate("phase3_child_agent", goal="Middle"), _finish()]
        ),
    )
    assert root_result.status == "completed"
    root_actions = campaigns_service.list_actions(session, session_id=root.id)
    child_id = (root_actions[0].result or {}).get("child_session_id")
    assert isinstance(child_id, str)
    child_result = run_agent_session(
        session,
        settings=settings,
        session_id=child_id,
        actor_id="tester",
        provider=ScriptedProvider(
            [_delegate("bounded_agent", goal="Too deep"), _finish()]
        ),
    )
    assert child_result.status == "terminated"
    assert child_result.termination_reason == "delegation_depth_exceeded"
    child_actions = campaigns_service.list_actions(session, session_id=child_id)
    assert child_actions[0].status == "failed"
    assert "Delegation depth limit" in (child_actions[0].error or "")
    campaign_two_sessions = campaigns_service.list_sessions(
        session, campaign_id=campaign_two.id
    )
    assert len(campaign_two_sessions) == 2

def test_messages_and_blackboard_persist_across_session_restart(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session, "Restart Persistence Lab")
    campaign_id = _campaign(session, project_id)
    sender = campaigns_service.create_agent_session(
        session,
        campaign_id=campaign_id,
        actor_id="tester",
        agent_definition_id="bounded_agent",
        goal="Sender",
    )
    recipient = campaigns_service.create_agent_session(
        session,
        campaign_id=campaign_id,
        actor_id="tester",
        agent_definition_id="bounded_agent",
        goal="Recipient",
    )
    message = messages_service.send_message(
        session,
        campaign_id=campaign_id,
        from_session_id=sender.id,
        to_session_id=recipient.id,
        kind="status",
        payload={"persisted": True},
        correlation_id="restart-corr",
        actor_id="tester",
    )
    entry = blackboard_service.publish_blackboard(
        session,
        campaign_id=campaign_id,
        namespace="shared",
        key="persisted",
        value={"ok": True},
        session_id=sender.id,
        actor_id="tester",
    )
    fresh_engine = create_db_engine(settings)
    try:
        fresh_factory = create_session_factory(fresh_engine)
        with fresh_factory() as fresh_session:
            stored_messages = list(
                fresh_session.scalars(
                    select(AgentMessageRecord).where(
                        AgentMessageRecord.campaign_id == campaign_id
                    )
                )
            )
            assert [item.id for item in stored_messages] == [message.id]
            assert stored_messages[0].payload == {"persisted": True}
            stored_entries = list(
                fresh_session.scalars(
                    select(AgentBlackboardEntry).where(
                        AgentBlackboardEntry.campaign_id == campaign_id
                    )
                )
            )
            assert [item.id for item in stored_entries] == [entry.id]
            assert stored_entries[0].value == {"ok": True}
    finally:
        fresh_engine.dispose()

