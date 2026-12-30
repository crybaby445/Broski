from __future__ import annotations

import json
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.agents.capability_supervisor import (
    CAPABILITY_SUPERVISOR_DEFAULT_LIMITS,
    create_goal_campaign,
    drive_capability_supervisor_session,
    resume_goal_campaign,
    run_capability_supervisor,
)
from broski.agents.providers.base import LLMMessage, LLMProvider, LLMResponse
from broski.agents.runtime import resume_agent_session, run_agent_session
from broski.api.app import create_app
from broski.api.deps import get_llm_provider
from broski.core.config import Settings
from broski.core.errors import BroskiError
from broski.db.models import (
    ApprovalRequest,
    AuthorizationRecord,
    Evidence,
    Job,
    ScopeRule,
)
from broski.domain import agent_budgets as budgets_service
from broski.domain import agent_campaigns as campaigns_service
from broski.domain import jobs as job_service
from broski.domain import projects as project_service


class ScriptedProvider(LLMProvider):
    name = "scripted-goal"
    model = "scripted-goal-model"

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


class EmptyProjectPipelineProvider(LLMProvider):
    name = "empty-pipeline"
    model = "empty-pipeline-model"

    def __init__(self) -> None:
        self.decisions: list[str] = []

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        payload = json.loads(messages[0].content)
        recent = payload.get("recent_actions", [])
        state = payload["campaign"]["state"]
        last = recent[-1] if recent else None
        action: dict[str, Any]
        if last is None:
            action = {
                "action_type": "delegate",
                "target_agent_id": "recon_agent",
                "goal": "Passive recon capability",
                "correlation_id": "goal-recon",
            }
        elif (
            last.get("action_type") == "delegate"
            and last.get("status") == "succeeded"
        ):
            action = {
                "action_type": "await_result",
                "correlation_id": (last.get("request") or {}).get("correlation_id"),
            }
        elif (
            last.get("action_type") == "await_result"
            and last.get("status") == "succeeded"
        ):
            handoff = (last.get("result") or {}).get("payload") or {}
            if handoff.get("kind") == "recon_summary":
                action = {
                    "action_type": "delegate",
                    "target_agent_id": "reporting_agent",
                    "goal": "Draft report capability",
                    "correlation_id": "goal-report",
                }
            else:
                action = {
                    "action_type": "update_campaign_state",
                    "updates": {
                        "completed_capabilities": list(
                            dict.fromkeys(
                                [
                                    *(state.get("completed_capabilities") or []),
                                    "recon_agent",
                                    "reporting_agent",
                                ]
                            )
                        ),
                        "gaps": [],
                    },
                }
        elif (
            last.get("action_type") == "update_campaign_state"
            and last.get("status") == "succeeded"
        ):
            action = {
                "action_type": "finish",
                "outcome": "completed",
                "reason": "objective_satisfied",
                "summary": "Goal campaign completed.",
            }
        else:
            action = {
                "action_type": "finish",
                "outcome": "completed",
                "reason": "objective_satisfied",
                "summary": "Goal campaign fallback finish.",
            }
        self.decisions.append(str(action.get("action_type")))
        return LLMResponse(
            text=json.dumps(action),
            provider=self.name,
            model=self.model,
            usage={"total_tokens": 7},
        )


def _project(
    session: Session,
    name: str = "Phase 6 Lab",
    *,
    auth: bool = False,
) -> str:
    project = project_service.create_project(
        session,
        actor_id="tester",
        name=name,
        default_recon_approval_policy="consequential",
    )
    session.commit()
    if auth:
        project_service.set_authorization(
            session,
            actor_id="tester",
            project_id=project.id,
            authorizer="Jane Doe",
            approval_reference="PHASE6-1",
            authorized_targets=["127.0.0.1/32"],
        )
        project_service.add_scope_rule(
            session,
            actor_id="tester",
            project_id=project.id,
            action="allow",
            target_type="ip",
            target_value="127.0.0.1",
            ports=[80],
            protocols=["tcp"],
            methods=["vuln_scan", "exploit_poc"],
            confirm=True,
        )
    return project.id


def _app_with_provider(settings: Settings, provider: LLMProvider) -> Any:
    app = create_app(settings)
    app.dependency_overrides[get_llm_provider] = lambda: provider
    return app


def _count(session: Session, model: Any, project_id: str) -> int:
    return len(list(session.scalars(select(model).where(model.project_id == project_id))))


def test_goal_campaign_api_budget_caps_state_driven_run_and_list(
    session: Session, settings: Settings
) -> None:
    provider = EmptyProjectPipelineProvider()
    app = _app_with_provider(settings, provider)
    with TestClient(app) as client:
        created = client.post("/api/projects", json={"name": "Goal API Project"})
        assert created.status_code == 201
        project_id = created.json()["id"]
        response = client.post(
            f"/api/projects/{project_id}/agent-campaigns",
            json={
                "objective": "Run goal campaign via API",
                "success_criteria": [],
                "budget": {
                    "max_turns": 12,
                    "max_tool_calls": 0,
                    "max_tokens": 20000,
                    "max_runtime_seconds": 300,
                    "max_child_agents": 2,
                    "max_delegation_depth": 1,
                    "max_concurrent_tasks": 2,
                },
                "no_progress_threshold": 3,
                "no_progress_action": "terminate",
                "allowed_agents": ["recon_agent", "reporting_agent"],
                "start": True,
            },
        )
        assert response.status_code == 201, response.text
        trace = response.json()
        campaign = trace["campaign"]
        campaign_id = campaign["id"]
        assert campaign["status"] == "completed"
        assert campaign["outcome"] == "completed"
        assert campaign["constraints"]["allowed_delegate_agents"] == [
            "recon_agent",
            "reporting_agent",
        ]
        session_defs = {
            item["agent_definition_id"] for item in trace["sessions"]
        }
        assert session_defs == {"supervisor", "recon_agent", "reporting_agent"}
        assert trace["counts"]["messages"] >= 2
        assert trace["counts"]["entity_links"] > 0

        second = client.post(
            f"/api/projects/{project_id}/agent-campaigns",
            json={
                "objective": "Create without budget overrides",
                "start": False,
            },
        )
        assert second.status_code == 201
        second_trace = second.json()
        assert second_trace["campaign"]["status"] == "active"
        assert len(second_trace["sessions"]) == 1
        listing = client.get(f"/api/projects/{project_id}/agent-campaigns")
        assert listing.status_code == 200
        assert {item["id"] for item in listing.json()} == {
            campaign_id,
            second_trace["campaign"]["id"],
        }

    session.expire_all()
    first_grant = budgets_service.get_campaign_grant(session, campaign_id)
    assert first_grant.max_turns == 12
    assert first_grant.max_child_agents == 2
    assert first_grant.max_delegation_depth == 1
    assert first_grant.max_concurrent_tasks == 2
    second_grant = budgets_service.get_campaign_grant(
        session, second_trace["campaign"]["id"]
    )
    assert second_grant.max_turns == CAPABILITY_SUPERVISOR_DEFAULT_LIMITS.max_turns
    assert (
        second_grant.max_child_agents
        == CAPABILITY_SUPERVISOR_DEFAULT_LIMITS.max_child_agents
    )
    assert (
        second_grant.max_delegation_depth
        == CAPABILITY_SUPERVISOR_DEFAULT_LIMITS.max_delegation_depth
    )
    assert _count(session, Job, project_id) == 0
    assert _count(session, ApprovalRequest, project_id) == 0
    assert _count(session, Evidence, project_id) == 0


def test_campaign_api_controls_pause_cancel_and_acknowledge_review(
    client: TestClient,
) -> None:
    created = client.post("/api/projects", json={"name": "Goal Controls Project"})
    assert created.status_code == 201
    project_id = created.json()["id"]
    create_one = client.post(
        f"/api/projects/{project_id}/agent-campaigns",
        json={
            "objective": "Pause and cancel me",
            "success_criteria": ["Criterion one"],
            "start": False,
        },
    )
    assert create_one.status_code == 201
    campaign_id = create_one.json()["campaign"]["id"]
    paused = client.post(
        f"/api/projects/{project_id}/agent-campaigns/{campaign_id}/pause"
    )
    assert paused.status_code == 200
    paused_trace = paused.json()
    assert paused_trace["campaign"]["status"] == "active"
    assert paused_trace["sessions"][0]["status"] == "waiting_human"
    assert paused_trace["sessions"][0]["pause_requested"] is True
    cancelled = client.post(
        f"/api/projects/{project_id}/agent-campaigns/{campaign_id}/cancel"
    )
    assert cancelled.status_code == 200
    cancelled_trace = cancelled.json()
    assert cancelled_trace["campaign"]["status"] == "cancelled"
    assert cancelled_trace["campaign"]["outcome"] == "cancelled"
    assert cancelled_trace["sessions"][0]["status"] == "cancelled"

    create_two = client.post(
        f"/api/projects/{project_id}/agent-campaigns",
        json={"objective": "Needs review ack", "success_criteria": ["Criterion"], "start": False},
    )
    assert create_two.status_code == 201
    second_id = create_two.json()["campaign"]["id"]
    acknowledged = client.post(
        f"/api/projects/{project_id}/agent-campaigns/{second_id}/acknowledge-review"
    )
    assert acknowledged.status_code == 200
    assert acknowledged.json()["campaign"]["review_acknowledged"] is True
    assert "agent.campaign_review_acknowledged" in [
        event["action"]
        for event in client.get(f"/api/projects/{project_id}/audit").json()
    ]


def test_review_gate_blocks_until_acknowledged_then_resumes(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session, "Phase 6 Review Gate")
    provider = ScriptedProvider(
        [
            {
                "action_type": "finish",
                "outcome": "completed",
                "reason": "objective_satisfied",
                "summary": "Ready for review.",
                "result": {"deliverable": "draft"},
            }
        ]
    )
    paused = run_capability_supervisor(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        objective="Produce reviewed outcome",
        success_criteria=["Evidence documented"],
        provider=provider,
    )
    assert paused.status == "waiting_human"
    assert paused.outcome is None
    assert paused.suspension_reason == "needs_human"
    assert paused.last_decision["decision"] == "await_review"
    assert paused.last_decision["reason"] == "success_criteria_review_required"
    actions = campaigns_service.list_actions(session, session_id=paused.id)
    assert len(actions) == 1
    assert actions[0].action_type == "finish"
    assert actions[0].status == "suspended"
    campaign = campaigns_service.get_campaign(session, paused.campaign_id)
    assert campaign.review_acknowledged is False
    assert campaign.status == "active"

    with pytest.raises(BroskiError) as exc_info:
        resume_agent_session(
            session,
            settings=settings,
            session_id=paused.id,
            actor_id="operator",
            provider=ScriptedProvider([]),
        )
    assert exc_info.value.code == "review_acknowledgement_required"

    acknowledged = campaigns_service.acknowledge_campaign_review(
        session,
        campaign_id=campaign.id,
        actor_id="operator",
        note="Criteria verified",
    )
    assert acknowledged.review_acknowledged is True
    resumed = resume_agent_session(
        session,
        settings=settings,
        session_id=paused.id,
        actor_id="operator",
        provider=ScriptedProvider([]),
    )
    assert resumed.status == "completed"
    assert resumed.outcome == "completed"
    assert resumed.termination_reason == "objective_satisfied"
    assert resumed.result_summary["review_acknowledged"] is True
    final_actions = campaigns_service.list_actions(session, session_id=paused.id)
    assert final_actions[0].status == "succeeded"
    final_campaign = campaigns_service.get_campaign(session, campaign.id)
    assert final_campaign.status == "completed"
    assert final_campaign.review_acknowledged is True


def test_goal_campaign_revocation_gate_stops_auth_and_scope_revoked_runs(
    session: Session, settings: Settings
) -> None:
    for kind, expected_reason in (
        ("authorization", "authorization_revoked"),
        ("scope", "scope_revoked"),
    ):

        class RevokingProvider(LLMProvider):
            name = "revoking-provider"
            model = "revoking-provider-model"

            def __init__(self, target_kind: str, project_id: str) -> None:
                self.target_kind = target_kind
                self.project_id = project_id
                self.calls = 0

            def chat(
                self,
                messages: list[LLMMessage],
                *,
                system: str | None = None,
                max_tokens: int | None = None,
            ) -> LLMResponse:
                self.calls += 1
                if self.calls == 1:
                    if self.target_kind == "authorization":
                        auth_record = session.scalars(
                            select(AuthorizationRecord).where(
                                AuthorizationRecord.project_id == self.project_id
                            )
                        ).one()
                        session.delete(auth_record)
                        session.commit()
                    else:
                        rule = session.scalars(
                            select(ScopeRule).where(
                                ScopeRule.project_id == self.project_id,
                                ScopeRule.action == "allow",
                            )
                        ).one()
                        session.delete(rule)
                        session.commit()
                return LLMResponse(
                    text=json.dumps(
                        {
                            "action_type": "update_campaign_state",
                            "updates": {
                                "hypotheses": [
                                    {
                                        "id": "h-revoke",
                                        "text": "Progress before revocation",
                                        "fingerprint": "revoke-fp",
                                    }
                                ]
                            },
                        }
                    ),
                    provider=self.name,
                    model=self.model,
                    usage={"total_tokens": 6},
                )

        project_id = _project(session, f"Phase 6 Revocation {kind}", auth=True)
        provider = RevokingProvider(kind, project_id)
        result = run_capability_supervisor(
            session,
            settings=settings,
            project_id=project_id,
            actor_id="tester",
            objective="Detect revoked authorization/scope",
            provider=provider,
        )
        assert result.status == "terminated"
        assert result.outcome == "terminated"
        assert result.termination_reason == expected_reason
        assert provider.calls == 1
        actions = campaigns_service.list_actions(session, session_id=result.id)
        assert len(actions) == 1
        assert actions[0].status == "succeeded"
        assert _count(session, Job, project_id) == 0
        assert _count(session, Evidence, project_id) == 0


def test_pause_and_resume_campaign_preserves_state_and_budgets(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session, "Phase 6 Pause Resume")

    class PausingProvider(LLMProvider):
        name = "pausing-provider"
        model = "pausing-provider-model"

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
            payload = json.loads(messages[0].content)
            if self.calls == 1:
                campaigns_service.pause_agent_session(
                    session,
                    session_id=payload["session"]["id"],
                    actor_id="operator",
                )
                action = {
                    "action_type": "update_campaign_state",
                    "updates": {
                        "hypotheses": [
                            {"id": "h-pause", "text": "Persist me", "fingerprint": "pause-fp"}
                        ]
                    },
                }
            else:
                action = {
                    "action_type": "finish",
                    "outcome": "completed",
                    "reason": "objective_satisfied",
                    "summary": "Resumed and completed.",
                }
            return LLMResponse(
                text=json.dumps(action),
                provider=self.name,
                model=self.model,
                usage={"total_tokens": 10},
            )

    campaign, supervisor = create_goal_campaign(
        session,
        project_id=project_id,
        actor_id="tester",
        objective="Pause mid-run then resume",
        budget_limits=CAPABILITY_SUPERVISOR_DEFAULT_LIMITS,
    )
    paused = drive_capability_supervisor_session(
        session,
        settings=settings,
        campaign=campaign,
        agent_session=supervisor,
        actor_id="tester",
        provider=PausingProvider(),
    )
    assert paused.status == "waiting_human"
    assert paused.outcome is None
    assert paused.pause_requested is True
    assert paused.last_decision["decision"] == "operator_pause"
    paused_actions = campaigns_service.list_actions(session, session_id=paused.id)
    assert len(paused_actions) == 1
    assert paused_actions[0].status == "succeeded"
    state_after_pause = campaigns_service.get_campaign(session, campaign.id)
    assert state_after_pause.state["hypotheses"][0]["fingerprint"] == "pause-fp"
    grant = budgets_service.get_session_grant(session, paused.id)
    usage_after_pause = budgets_service.grant_usage_summary(session, grant=grant)
    assert usage_after_pause["turns"]["used"] == 1
    assert usage_after_pause["tokens"]["used"] == 10

    resumed = resume_goal_campaign(
        session,
        settings=settings,
        campaign_id=campaign.id,
        actor_id="operator",
        provider=ScriptedProvider(
            [
                {
                    "action_type": "finish",
                    "outcome": "completed",
                    "reason": "objective_satisfied",
                    "summary": "Resumed and completed.",
                }
            ]
        ),
    )
    assert resumed.status == "completed"
    assert resumed.outcome == "completed"
    assert resumed.pause_requested is False
    assert resumed.turn_count == 2
    final_actions = campaigns_service.list_actions(session, session_id=resumed.id)
    assert [action.status for action in final_actions] == ["succeeded", "succeeded"]
    final_campaign = campaigns_service.get_campaign(session, campaign.id)
    assert final_campaign.status == "completed"
    assert final_campaign.state["hypotheses"][0]["fingerprint"] == "pause-fp"
    usage_after_resume = budgets_service.grant_usage_summary(session, grant=grant)
    assert usage_after_resume["turns"]["used"] == 2
    assert usage_after_resume["tokens"]["used"] == 20


def test_approval_suspension_resume_preserves_budget_and_ledger(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session, "Phase 6 Approval Budget", auth=True)
    campaign = campaigns_service.create_campaign(
        session,
        project_id=project_id,
        actor_id="tester",
        objective="Approval budget preservation",
        budget_limits=CAPABILITY_SUPERVISOR_DEFAULT_LIMITS,
    )
    recon_session = campaigns_service.create_agent_session(
        session,
        campaign_id=campaign.id,
        actor_id="tester",
        agent_definition_id="recon_agent",
        goal="Request approval-gated scan",
    )
    first_provider = ScriptedProvider(
        [
            {
                "action_type": "request_tool",
                "capability_id": "recon_consequential",
                "method": "vuln_scan",
                "target": "127.0.0.1",
                "port": 80,
                "protocol": "tcp",
                "parameters": {},
            }
        ]
    )
    waiting = run_agent_session(
        session,
        settings=settings,
        session_id=recon_session.id,
        actor_id="tester",
        provider=first_provider,
    )
    assert waiting.status == "waiting_approval"
    grant = budgets_service.get_session_grant(session, waiting.id)
    usage_before = budgets_service.grant_usage_summary(session, grant=grant)
    assert usage_before["turns"]["used"] == 1
    assert usage_before["tokens"]["used"] == 10
    assert usage_before["tool_calls"]["used"] == 1
    approval = session.scalars(
        select(ApprovalRequest).where(ApprovalRequest.project_id == project_id)
    ).one()
    job_service.decide_approval(
        session,
        actor_id="reviewer",
        approval_id=approval.id,
        approve=True,
        reason="approved for budget test",
    )
    resume_provider = ScriptedProvider(
        [
            {
                "action_type": "finish",
                "outcome": "completed",
                "reason": "objective_satisfied",
                "summary": "Completed after approval.",
            }
        ]
    )
    resumed = resume_agent_session(
        session,
        settings=settings,
        session_id=waiting.id,
        actor_id="reviewer",
        provider=resume_provider,
    )
    assert resumed.status == "completed"
    usage_after = budgets_service.grant_usage_summary(session, grant=grant)
    assert usage_after["turns"]["used"] == 2
    assert usage_after["tokens"]["used"] == 20
    assert usage_after["tool_calls"]["used"] == 1
    assert usage_after["turns"]["limit"] == CAPABILITY_SUPERVISOR_DEFAULT_LIMITS.max_turns
    assert usage_after["tokens"]["limit"] == CAPABILITY_SUPERVISOR_DEFAULT_LIMITS.max_tokens


def test_goal_campaign_repeated_recon_rounds_no_false_no_progress(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session, "Phase 6 Repeated Recon")

    class RepeatedReconProvider(LLMProvider):
        name = "repeated-recon"
        model = "repeated-recon-model"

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
            payload = json.loads(messages[0].content)
            recent = payload.get("recent_actions", [])
            state = payload["campaign"]["state"]
            last = recent[-1] if recent else None
            if last is None:
                action = {
                    "action_type": "delegate",
                    "target_agent_id": "recon_agent",
                    "goal": "First recon round",
                    "correlation_id": "recon-1",
                }
            elif (
                last.get("action_type") == "delegate"
                and last.get("status") == "succeeded"
            ):
                action = {
                    "action_type": "await_result",
                    "correlation_id": (last.get("request") or {}).get("correlation_id"),
                }
            elif (
                last.get("action_type") == "await_result"
                and last.get("status") == "succeeded"
            ):
                handoff = (last.get("result") or {}).get("payload") or {}
                if handoff.get("kind") == "recon_summary":
                    delegated_goals = {
                        (item.get("request") or {}).get("goal")
                        for item in recent
                        if item.get("action_type") == "delegate"
                    }
                    if "Second recon round" not in delegated_goals:
                        action = {
                            "action_type": "delegate",
                            "target_agent_id": "recon_agent",
                            "goal": "Second recon round",
                            "correlation_id": "recon-2",
                        }
                    else:
                        action = {
                            "action_type": "update_campaign_state",
                            "updates": {
                                "completed_capabilities": list(
                                    dict.fromkeys(
                                        [
                                            *(state.get("completed_capabilities") or []),
                                            "recon_agent",
                                        ]
                                    )
                                ),
                                "gaps": [],
                            },
                        }
                else:
                    action = {
                        "action_type": "finish",
                        "outcome": "completed",
                        "reason": "objective_satisfied",
                        "summary": "Recon rounds done.",
                    }
            elif (
                last.get("action_type") == "update_campaign_state"
                and last.get("status") == "succeeded"
            ):
                action = {
                    "action_type": "finish",
                    "outcome": "completed",
                    "reason": "objective_satisfied",
                    "summary": "Recon rounds completed.",
                }
            else:
                action = {
                    "action_type": "finish",
                    "outcome": "completed",
                    "reason": "objective_satisfied",
                    "summary": "Fallback finish.",
                }
            return LLMResponse(
                text=json.dumps(action),
                provider=self.name,
                model=self.model,
                usage={"total_tokens": 8},
            )

    result = run_capability_supervisor(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        objective="Run repeated recon rounds",
        provider=RepeatedReconProvider(),
        no_progress_threshold=2,
    )
    assert result.status == "completed"
    assert result.outcome == "completed"
    children = [
        item
        for item in campaigns_service.list_sessions(
            session, campaign_id=result.campaign_id
        )
        if item.parent_session_id == result.id
    ]
    assert len(children) == 2
    assert {item.agent_definition_id for item in children} == {"recon_agent"}
    actions = campaigns_service.list_actions(session, session_id=result.id)
    delegate_actions = [
        action for action in actions if action.action_type == "delegate"
    ]
    assert [action.status for action in delegate_actions] == ["succeeded", "succeeded"]
    progressed = [
        action
        for action in delegate_actions
        if action.progress_delta and action.progress_delta.get("progress")
    ]
    assert len(progressed) == 2


def test_goal_campaign_ui_submission_and_listing(client: TestClient) -> None:
    created = client.post("/api/projects", json={"name": "Phase 6 UI Project"})
    assert created.status_code == 201
    project_id = created.json()["id"]
    page = client.get(f"/projects/{project_id}")
    assert page.status_code == 200
    assert "Agent goal campaigns" in page.text
    assert f"/ui/projects/{project_id}/agent-campaigns" in page.text
    submitted = client.post(
        f"/ui/projects/{project_id}/agent-campaigns",
        data={
            "objective": "UI created goal campaign",
            "success_criteria": "Draft report exists",
            "max_turns": "8",
            "max_child_agents": "2",
            "max_delegation_depth": "1",
            "max_concurrent_tasks": "2",
        },
        follow_redirects=False,
    )
    assert submitted.status_code == 303
    refreshed = client.get(f"/projects/{project_id}")
    assert "UI created goal campaign" in refreshed.text
    cancel_form = client.post(
        f"/ui/agent-campaigns/{client.get(f'/api/projects/{project_id}/agent-campaigns').json()[0]['id']}/cancel",
        follow_redirects=False,
    )
    assert cancel_form.status_code == 303
    final = client.get(f"/projects/{project_id}")
    assert "cancelled" in final.text
