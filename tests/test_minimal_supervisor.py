from __future__ import annotations

import json
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from broski.agents.contracts import (
    SUPERVISOR_ACTION_SET,
    ActionType,
    AgentBudgetLimits,
)
from broski.agents.minimal_supervisor import (
    m1_campaign_constraints,
    run_minimal_supervisor,
)
from broski.agents.providers.base import LLMMessage, LLMProvider, LLMResponse
from broski.agents.registry import AGENT_REGISTRY
from broski.agents.runtime import resume_agent_session, run_agent_session
from broski.agents.specialists import SPECIALIST_DEFINITION_IDS
from broski.core.config import Settings
from broski.core.errors import BroskiError
from broski.db.models import (
    ApprovalRequest,
    Evidence,
    Job,
    Report,
)
from broski.domain import agent_budgets as budgets_service
from broski.domain import agent_campaigns as campaigns_service
from broski.domain import agent_messages as messages_service
from broski.domain import capabilities as capability_service
from broski.domain import inventory as inventory_service
from broski.domain import projects as project_service
from broski.domain.agent_trace import campaign_trace


class ScriptedProvider(LLMProvider):
    name = "scripted-m1"
    model = "scripted-m1-model"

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


class StateDrivenSupervisorProvider(LLMProvider):
    name = "state-driven-m1"
    model = "state-driven-m1-model"

    def __init__(self) -> None:
        self.calls = 0
        self.decisions: list[tuple[str, str]] = []

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        self.calls += 1
        payload = json.loads(messages[0].content)
        state = payload["campaign"]["state"]
        recent = payload.get("recent_actions", [])
        objective = payload["campaign"]["objective"]
        last = recent[-1] if recent else None
        action: dict[str, Any]
        if last is None:
            action = self._delegate_recon(objective)
        elif (
            last.get("action_type") == "delegate"
            and last.get("status") == "succeeded"
        ):
            correlation_id = (last.get("request") or {}).get("correlation_id")
            action = {
                "action_type": "await_result",
                "correlation_id": correlation_id,
            }
        elif (
            last.get("action_type") == "await_result"
            and last.get("status") == "succeeded"
        ):
            result = last.get("result") or {}
            handoff = result.get("payload") or {}
            handoff_kind = handoff.get("kind")
            completed = list(state.get("completed_capabilities") or [])
            if handoff_kind == "recon_summary":
                if int(handoff.get("asset_count") or 0) > 0 and (
                    "research_specialist" not in completed
                ):
                    action = self._delegate_research(handoff)
                else:
                    action = {
                        "action_type": "update_campaign_state",
                        "updates": {
                            "completed_capabilities": list(
                                dict.fromkeys([*completed, "recon_specialist"])
                            ),
                            "gaps": [
                                {
                                    "code": "no_recon_assets",
                                    "description": "Recon found no assets to research.",
                                }
                            ],
                        },
                    }
            elif handoff_kind == "research_items":
                action = {
                    "action_type": "update_campaign_state",
                    "updates": {
                        "completed_capabilities": list(
                            dict.fromkeys(
                                [
                                    *completed,
                                    "recon_specialist",
                                    "research_specialist",
                                ]
                            )
                        ),
                        "hypotheses": [
                            {
                                "id": "h-1",
                                "text": "Seeded web asset has research hypotheses.",
                                "fingerprint": "m1-fp-1",
                            }
                        ],
                        "gaps": [],
                    },
                }
            else:
                action = self._finish(objective, handoff_kind or "unknown")
        elif (
            last.get("action_type") == "update_campaign_state"
            and last.get("status") == "succeeded"
        ):
            action = self._finish(objective, "state updated")
        else:
            action = self._finish(objective, "no further action")
        self.decisions.append((str(action.get("action_type")), objective))
        return LLMResponse(
            text=json.dumps(action),
            provider=self.name,
            model=self.model,
            usage={"total_tokens": 12},
        )

    def _delegate_recon(self, objective: str) -> dict[str, Any]:
        return {
            "action_type": "delegate",
            "target_agent_id": "recon_specialist",
            "goal": f"Analyze passive recon inventory for objective: {objective}",
            "correlation_id": "m1-recon",
            "context": {"objective": objective, "mode": "passive_only"},
            "budget_grant": {"max_turns": 2},
        }

    def _delegate_research(self, recon_handoff: dict[str, Any]) -> dict[str, Any]:
        return {
            "action_type": "delegate",
            "target_agent_id": "research_specialist",
            "goal": "Analyze recon handoff for likely vulnerabilities and exposure",
            "correlation_id": "m1-research",
            "context": {
                "recon_summary": {
                    "asset_count": recon_handoff.get("asset_count"),
                    "asset_ids": recon_handoff.get("asset_ids"),
                    "gap_codes": recon_handoff.get("gap_codes"),
                }
            },
            "budget_grant": {"max_turns": 2},
        }

    def _finish(self, objective: str, note: str) -> dict[str, Any]:
        return {
            "action_type": "finish",
            "outcome": "completed",
            "reason": "objective_satisfied",
            "summary": f"Coordinated campaign for '{objective}' ({note}).",
        }


def _project(session: Session, name: str = "M1 Supervisor Lab") -> str:
    project = project_service.create_project(session, actor_id="tester", name=name)
    session.commit()
    return project.id


def _seed_web_asset(session: Session, project_id: str) -> None:
    asset = inventory_service.upsert_asset(
        session,
        project_id=project_id,
        identifier="app.example.test",
        kind="domain",
        details={"exposure": "external", "criticality": "high"},
    )
    inventory_service.upsert_service(
        session,
        project_id=project_id,
        asset_id=asset.id,
        port=443,
        protocol="tcp",
        name="https",
        product="nginx",
        version="1.24",
    )
    session.commit()


def _limit(
    *,
    max_turns: int = 10,
    max_child_agents: int = 3,
    max_delegation_depth: int = 1,
    max_concurrent_tasks: int = 2,
) -> AgentBudgetLimits:
    return AgentBudgetLimits(
        max_turns=max_turns,
        max_tool_calls=0,
        max_tokens=20000,
        max_cost_micros=None,
        max_runtime_seconds=600,
        max_child_agents=max_child_agents,
        max_delegation_depth=max_delegation_depth,
        max_concurrent_tasks=max_concurrent_tasks,
    )


def _count(session: Session, model: Any, project_id: str) -> int:
    return int(
        session.scalar(
            select(func.count()).select_from(model).where(model.project_id == project_id)
        )
        or 0
    )


def test_m1_demo_delegates_recon_then_research_and_records_provenance(
    client: TestClient, session: Session, settings: Settings
) -> None:
    project_id = _project(session, "M1 State Driven Demo")
    _seed_web_asset(session, project_id)
    provider = StateDrivenSupervisorProvider()
    result = run_minimal_supervisor(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        objective="Assess the authorized web presence",
        provider=provider,
    )
    assert result.status == "completed"
    assert result.outcome == "completed"
    assert result.termination_reason == "objective_satisfied"
    assert result.agent_definition_id == "supervisor"
    actions = campaigns_service.list_actions(session, session_id=result.id)
    assert [action.action_type for action in actions] == [
        "delegate",
        "await_result",
        "delegate",
        "await_result",
        "update_campaign_state",
        "finish",
    ]
    assert [action.status for action in actions] == [
        "succeeded",
        "succeeded",
        "succeeded",
        "succeeded",
        "succeeded",
        "succeeded",
    ]
    assert all(action.action_type != "request_tool" for action in actions)
    assert provider.decisions[0][0] == "delegate"
    assert provider.decisions[-1][0] == "finish"
    assert (actions[0].request or {})["target_agent_id"] == "recon_specialist"
    assert (actions[2].request or {})["target_agent_id"] == "research_specialist"
    assert (actions[1].result or {}).get("payload", {}).get("kind") == "recon_summary"
    assert (actions[3].result or {}).get("payload", {}).get("kind") == "research_items"

    campaign = campaigns_service.get_campaign(session, result.campaign_id)
    assert campaign.status == "completed"
    assert campaign.outcome == "completed"
    assert campaign.constraints["allowed_delegate_agents"] == sorted(
        SPECIALIST_DEFINITION_IDS
    )
    assert set(campaign.state["completed_capabilities"]) == {
        "recon_specialist",
        "research_specialist",
    }
    assert campaign.state["hypotheses"][0]["fingerprint"] == "m1-fp-1"
    assert campaign.state["gaps"] == []

    sessions = campaigns_service.list_sessions(session, campaign_id=campaign.id)
    assert len(sessions) == 3
    children = [item for item in sessions if item.parent_session_id == result.id]
    assert {item.agent_definition_id for item in children} == {
        "recon_specialist",
        "research_specialist",
    }
    assert all(item.status == "completed" for item in children)
    assert all(item.turn_count == 1 for item in children)
    for child in children:
        child_actions = campaigns_service.list_actions(session, session_id=child.id)
        assert len(child_actions) == 1
        assert child_actions[0].action_type == "specialist_analysis"
        assert child_actions[0].status == "succeeded"

    messages = messages_service.list_messages(session, campaign_id=campaign.id)
    kinds = [message.kind for message in messages]
    assert kinds.count("delegate") == 2
    assert kinds.count("handoff") == 2
    assert kinds.count("result") == 0
    assert all(message.status == "processed" for message in messages)
    handoff_kinds = {
        message.payload.get("kind")
        for message in messages
        if message.kind == "handoff"
    }
    assert handoff_kinds == {"recon_summary", "research_items"}

    parent_grant = budgets_service.get_session_grant(session, result.id)
    parent_summary = budgets_service.grant_usage_summary(session, grant=parent_grant)
    assert parent_summary["child_agents"]["used"] == 2
    assert parent_summary["child_agents"]["limit"] == 3
    assert parent_summary["turns"]["used"] == 8
    # 6 supervisor turns + 1 specialist turn per child are rolled up to the parent grant.
    campaign_grant = budgets_service.get_campaign_grant(session, campaign.id)
    campaign_summary = budgets_service.grant_usage_summary(
        session, grant=campaign_grant
    )
    assert campaign_summary["child_agents"]["used"] == 2

    trace = campaign_trace(session, campaign.id)
    assert trace["counts"]["sessions"] == 3
    assert trace["counts"]["actions"] == 8
    assert trace["counts"]["messages"] == 4
    assert trace["counts"]["entity_links"] > 0
    relations = [link["relation"] for link in trace["entity_links"]]
    assert relations.count("delegated_to") == 2
    assert "references" in relations
    assert "produced_by" in relations

    api_trace = client.get(
        f"/api/projects/{project_id}/agent-campaigns/{campaign.id}/trace"
    )
    assert api_trace.status_code == 200
    assert api_trace.json()["campaign"]["id"] == campaign.id
    assert api_trace.json()["counts"]["sessions"] == 3

    assert _count(session, Job, project_id) == 0
    assert _count(session, ApprovalRequest, project_id) == 0
    assert _count(session, Evidence, project_id) == 0
    assert _count(session, Report, project_id) == 0


def test_m1_state_driven_supervisor_skips_research_when_no_recon_assets(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session, "M1 Empty Project")
    provider = StateDrivenSupervisorProvider()
    result = run_minimal_supervisor(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        objective="Assess an empty authorized surface",
        provider=provider,
    )
    assert result.status == "completed"
    actions = campaigns_service.list_actions(session, session_id=result.id)
    assert [action.action_type for action in actions] == [
        "delegate",
        "await_result",
        "update_campaign_state",
        "finish",
    ]
    campaign = campaigns_service.get_campaign(session, result.campaign_id)
    children = campaigns_service.list_sessions(session, campaign_id=campaign.id)
    assert len(children) == 2
    assert {item.agent_definition_id for item in children if item.id != result.id} == {
        "recon_specialist"
    }
    assert campaign.state["completed_capabilities"] == ["recon_specialist"]
    assert campaign.state["gaps"][0]["code"] == "no_recon_assets"
    messages = messages_service.list_messages(session, campaign_id=campaign.id)
    assert [message.kind for message in messages].count("handoff") == 1
    assert "research_items" not in {
        message.payload.get("kind")
        for message in messages
        if message.kind == "handoff"
    }
    assert _count(session, Job, project_id) == 0
    assert _count(session, ApprovalRequest, project_id) == 0


def test_m1_structural_boundaries_block_tools_active_targets_and_publishing(
    session: Session, settings: Settings
) -> None:
    supervisor_definition = AGENT_REGISTRY.get_definition("supervisor")
    assert supervisor_definition is not None
    assert set(supervisor_definition.allowed_actions) == SUPERVISOR_ACTION_SET
    assert supervisor_definition.allowed_capabilities == []
    assert supervisor_definition.is_coordination_only
    for definition_id in ("recon_specialist", "research_specialist"):
        definition = AGENT_REGISTRY.get_definition(definition_id)
        assert definition is not None
        assert definition.allow_delegation is False
        assert ActionType.REQUEST_TOOL not in definition.allowed_actions
        assert len(definition.allowed_capabilities) == 1
        manifest = capability_service.get_capability(definition.allowed_capabilities[0])
        assert manifest is not None
        assert manifest.tool_methods == []
        assert manifest.execution_class.value == "passive"
        assert manifest.risk_tier == 0

    project_id = _project(session, "M1 Boundary Lab")
    provider = ScriptedProvider(
        [
            {
                "action_type": "request_tool",
                "capability_id": "recon_passive",
                "method": "http_get",
                "target": "127.0.0.1",
                "port": 80,
                "protocol": "tcp",
                "parameters": {},
            },
            {
                "action_type": "delegate",
                "target_agent_id": "bounded_agent",
                "goal": "Attempt active worker delegation",
                "correlation_id": "blocked-delegate",
            },
            {
                "action_type": "finish",
                "outcome": "completed",
                "reason": "objective_satisfied",
                "summary": "Finished after denied attempts.",
            },
        ]
    )
    result = run_minimal_supervisor(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        objective="Try disallowed supervisor paths",
        provider=provider,
        no_progress_threshold=5,
    )
    assert result.status == "completed"
    actions = campaigns_service.list_actions(session, session_id=result.id)
    assert [action.status for action in actions] == [
        "denied",
        "denied",
        "succeeded",
    ]
    assert "not allowed for this agent" in (actions[0].error or "")
    assert "delegate_target_not_allowed" in (actions[1].error or "")
    campaign = campaigns_service.get_campaign(session, result.campaign_id)
    sessions = campaigns_service.list_sessions(session, campaign_id=campaign.id)
    assert len(sessions) == 1
    assert _count(session, Job, project_id) == 0
    assert _count(session, ApprovalRequest, project_id) == 0
    assert _count(session, Evidence, project_id) == 0
    assert _count(session, Report, project_id) == 0


def test_m1_supervisor_delegation_cap_and_budget_grant_limits(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session, "M1 Budget Lab")

    class EndlessDelegateProvider(LLMProvider):
        name = "endless-delegate"
        model = "endless-delegate-model"

        def __init__(self) -> None:
            self.calls = 0

        def chat(
            self,
            messages: list[LLMMessage],
            *,
            system: str | None = None,
            max_tokens: int | None = None,
        ) -> LLMResponse:
            self.calls += 1
            return LLMResponse(
                text=json.dumps(
                    {
                        "action_type": "delegate",
                        "target_agent_id": "recon_specialist",
                        "goal": f"Child task {self.calls}",
                        "correlation_id": f"child-corr-{self.calls}",
                    }
                ),
                provider=self.name,
                model=self.model,
                usage={"total_tokens": 5},
            )

    provider = EndlessDelegateProvider()
    result = run_minimal_supervisor(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        objective="Attempt too many delegations",
        provider=provider,
        budget_limits=_limit(max_child_agents=2, max_concurrent_tasks=10),
        no_progress_threshold=5,
    )
    assert result.status == "terminated"
    assert result.termination_reason == "child_limit_exceeded"
    actions = campaigns_service.list_actions(session, session_id=result.id)
    assert [action.status for action in actions] == [
        "succeeded",
        "succeeded",
        "denied",
    ]
    children = [
        item
        for item in campaigns_service.list_sessions(
            session, campaign_id=result.campaign_id
        )
        if item.parent_session_id == result.id
    ]
    assert len(children) == 2
    parent_grant = budgets_service.get_session_grant(session, result.id)
    summary = budgets_service.grant_usage_summary(session, grant=parent_grant)
    assert summary["child_agents"]["limit"] == 2
    assert summary["child_agents"]["used"] == 2

    provider_two = ScriptedProvider(
        [
            {
                "action_type": "delegate",
                "target_agent_id": "recon_specialist",
                "goal": "Too-large child grant",
                "correlation_id": "oversized",
                "budget_grant": {"max_turns": 99},
            },
            {
                "action_type": "finish",
                "outcome": "completed",
                "reason": "objective_satisfied",
                "summary": "Stopped after invalid grant.",
            },
        ]
    )
    second = run_minimal_supervisor(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        objective="Try to raise child budget",
        provider=provider_two,
        budget_limits=_limit(max_turns=4),
        no_progress_threshold=5,
    )
    assert second.status == "completed"
    second_actions = campaigns_service.list_actions(session, session_id=second.id)
    assert second_actions[0].status == "failed"
    assert "agent_budget_exceeds_parent" in (second_actions[0].error or "")
    assert len(campaigns_service.list_sessions(session, campaign_id=second.campaign_id)) == 1
    second_grant = budgets_service.get_session_grant(session, second.id)
    assert second_grant.max_turns == 4


def test_child_budget_exhaustion_is_reported_to_supervisor(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session, "M1 Child Budget Lab")
    campaign = campaigns_service.create_campaign(
        session,
        project_id=project_id,
        actor_id="tester",
        objective="Child runs out of turns",
        constraints={"m1": True},
        budget_limits=_limit(max_child_agents=2, max_delegation_depth=1),
    )
    parent = campaigns_service.create_agent_session(
        session,
        campaign_id=campaign.id,
        actor_id="tester",
        agent_definition_id="supervisor",
        goal="Delegate child with tight budget",
    )
    parent_provider = ScriptedProvider(
        [
            {
                "action_type": "delegate",
                "target_agent_id": "bounded_agent",
                "goal": "Child with one turn",
                "correlation_id": "tight-child",
                "budget_grant": {"max_turns": 1},
            },
            {
                "action_type": "await_result",
                "correlation_id": "tight-child",
            },
        ]
    )
    waiting_parent = run_agent_session(
        session,
        settings=settings,
        session_id=parent.id,
        actor_id="tester",
        provider=parent_provider,
    )
    assert waiting_parent.status == "waiting_message"
    parent_actions = campaigns_service.list_actions(session, session_id=parent.id)
    child_id = (parent_actions[0].result or {}).get("child_session_id")
    assert isinstance(child_id, str)
    child_grant = budgets_service.get_session_grant(session, child_id)
    assert child_grant.max_turns == 1
    child_provider = ScriptedProvider(
        [
            {
                "action_type": "update_campaign_state",
                "updates": {
                    "hypotheses": [
                        {"id": "h-1", "text": "Child progress", "fingerprint": "c-fp"}
                    ]
                },
            },
            {
                "action_type": "finish",
                "outcome": "completed",
                "reason": "objective_satisfied",
                "summary": "Should not run because turn budget is exhausted.",
            },
        ]
    )
    child_result = run_agent_session(
        session,
        settings=settings,
        session_id=child_id,
        actor_id="tester",
        provider=child_provider,
    )
    assert child_result.status == "terminated"
    assert child_result.termination_reason == "turn_limit_exceeded"
    assert child_provider.calls == 1
    child_summary = budgets_service.grant_usage_summary(session, grant=child_grant)
    assert child_summary["turns"]["used"] == 1
    assert child_summary["turns"]["remaining"] == 0

    refreshed_parent = campaigns_service.get_session(session, parent.id)
    assert refreshed_parent.status == "created"
    resume_provider = ScriptedProvider(
        [
            {
                "action_type": "finish",
                "outcome": "completed",
                "reason": "objective_satisfied",
                "summary": "Supervisor observed child budget exhaustion.",
            }
        ]
    )
    completed_parent = resume_agent_session(
        session,
        settings=settings,
        session_id=parent.id,
        actor_id="tester",
        provider=resume_provider,
    )
    assert completed_parent.status == "completed"
    final_actions = campaigns_service.list_actions(session, session_id=parent.id)
    await_result = final_actions[1].result or {}
    assert await_result["payload"]["outcome"] == "terminated"
    assert await_result["payload"]["termination_reason"] == "turn_limit_exceeded"


def test_m1_no_progress_duplicate_delegate_and_turn_limit_and_cancel(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session, "M1 Limits Lab")
    duplicate_delegate = {
        "action_type": "delegate",
        "target_agent_id": "recon_specialist",
        "goal": "Repeated identical delegation",
        "correlation_id": "dup-corr",
    }
    provider = ScriptedProvider(
        [duplicate_delegate, duplicate_delegate, duplicate_delegate]
    )
    no_progress = run_minimal_supervisor(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        objective="Repeated identical delegation",
        provider=provider,
        no_progress_threshold=2,
    )
    assert no_progress.status == "terminated"
    assert no_progress.termination_reason == "no_progress"
    no_progress_actions = campaigns_service.list_actions(
        session, session_id=no_progress.id
    )
    assert [action.status for action in no_progress_actions] == [
        "succeeded",
        "duplicate",
        "duplicate",
    ]
    children = [
        item
        for item in campaigns_service.list_sessions(
            session, campaign_id=no_progress.campaign_id
        )
        if item.parent_session_id == no_progress.id
    ]
    assert len(children) == 1

    turn_limited = run_minimal_supervisor(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        objective="Turn limit",
        provider=ScriptedProvider(
            [
                {
                    "action_type": "update_campaign_state",
                    "updates": {
                        "hypotheses": [
                            {"id": "h-1", "text": "Progress", "fingerprint": "t-fp"}
                        ]
                    },
                },
                {
                    "action_type": "finish",
                    "outcome": "completed",
                    "reason": "objective_satisfied",
                    "summary": "Unreachable",
                },
            ]
        ),
        budget_limits=_limit(max_turns=1),
    )
    assert turn_limited.status == "terminated"
    assert turn_limited.termination_reason == "turn_limit_exceeded"

    campaign = campaigns_service.create_campaign(
        session,
        project_id=project_id,
        actor_id="tester",
        objective="Cancel waiting supervisor",
        constraints=m1_campaign_constraints(),
        budget_limits=_limit(),
    )
    parent = campaigns_service.create_agent_session(
        session,
        campaign_id=campaign.id,
        actor_id="tester",
        agent_definition_id="supervisor",
        goal="Cancel while waiting",
    )
    waiting = run_agent_session(
        session,
        settings=settings,
        session_id=parent.id,
        actor_id="tester",
        provider=ScriptedProvider(
            [
                {
                    "action_type": "delegate",
                    "target_agent_id": "recon_specialist",
                    "goal": "Child not run",
                    "correlation_id": "cancel-corr",
                },
                {
                    "action_type": "await_result",
                    "correlation_id": "cancel-corr",
                },
            ]
        ),
    )
    assert waiting.status == "waiting_message"
    cancelled = campaigns_service.cancel_agent_session(
        session, session_id=parent.id, actor_id="operator"
    )
    assert cancelled.status == "cancelled"
    assert cancelled.termination_reason == "operator_cancelled"
    with pytest.raises(BroskiError) as exc_info:
        resume_agent_session(
            session,
            settings=settings,
            session_id=parent.id,
            actor_id="operator",
            provider=ScriptedProvider([]),
        )
    assert exc_info.value.code == "agent_session_not_resumable"
    assert _count(session, Job, project_id) == 0
    assert _count(session, ApprovalRequest, project_id) == 0
    assert _count(session, Report, project_id) == 0
