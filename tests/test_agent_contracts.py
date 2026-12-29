from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from broski.agents.contracts import (
    SUPERVISOR_ACTION_SET,
    ActionType,
    AgentBudgetLimits,
    AgentDefinitionSpec,
    AgentMessage,
    AwaitResultAction,
    CampaignGap,
    CampaignState,
    CapabilityDomain,
    CapabilityManifest,
    DelegateAction,
    EntityLink,
    EntityRef,
    EntityType,
    ExecutionClass,
    FinishAction,
    OutcomeReason,
    ReconSummaryPayload,
    RelationType,
    RequestToolAction,
    UpdateCampaignStateAction,
    parse_agent_action,
    parse_handoff_payload,
)


def test_parse_agent_action_handles_json_and_rejects_invalid_payloads() -> None:
    raw = json.dumps(
        {
            "action_type": "request_tool",
            "capability_id": "recon_active",
            "method": "http_get",
            "target": "example.test",
            "port": 443,
            "protocol": "tcp",
            "parameters": {},
            "reasoning": "Probe a scope-approved service",
        }
    )
    action = parse_agent_action(f"```json\n{raw}\n```")
    assert isinstance(action, RequestToolAction)
    assert action.method == "http_get"
    assert action.target == "example.test"

    delegate = parse_agent_action(
        {
            "action_type": "delegate",
            "target_agent_id": "research",
            "goal": "Map likely weak points",
            "budget_grant": {"max_turns": 3},
        }
    )
    assert isinstance(delegate, DelegateAction)
    assert delegate.budget_grant is not None
    assert delegate.budget_grant.max_turns == 3

    with pytest.raises(ValueError):
        parse_agent_action("not json")
    with pytest.raises(ValidationError):
        parse_agent_action({"action_type": "launch_missile"})
    with pytest.raises(ValidationError):
        parse_agent_action(
            {
                "action_type": "request_tool",
                "capability_id": "recon_active",
                "method": "http_get",
                "target": "example.test",
                "unexpected": True,
            }
        )


def test_supervisor_action_boundary_is_coordination_only() -> None:
    supervisor = AgentDefinitionSpec(
        id="supervisor",
        display_name="Supervisor",
        description="Delegates bounded work to specialist agents.",
        allowed_actions=[
            ActionType.DELEGATE,
            ActionType.AWAIT_RESULT,
            ActionType.UPDATE_CAMPAIGN_STATE,
            ActionType.ASK_HUMAN,
            ActionType.FINISH,
        ],
        allow_delegation=True,
    )
    assert set(supervisor.allowed_actions) == SUPERVISOR_ACTION_SET
    assert supervisor.is_coordination_only
    assert ActionType.REQUEST_TOOL not in supervisor.allowed_actions
    assert ActionType.SEND_MESSAGE not in supervisor.allowed_actions

    with pytest.raises(ValidationError):
        AgentDefinitionSpec(
            id="bad_supervisor",
            display_name="Bad",
            description="Delegates without permission flag.",
            allowed_actions=[ActionType.DELEGATE, ActionType.FINISH],
        )

    worker = AgentDefinitionSpec(
        id="recon_worker",
        display_name="Recon",
        description="Runs approved passive analysis.",
        allowed_actions=[ActionType.REQUEST_TOOL, ActionType.FINISH],
    )
    assert not worker.is_coordination_only


def test_capability_manifest_and_budget_validation() -> None:
    manifest = CapabilityManifest(
        id="recon_active",
        domain=CapabilityDomain.RECON,
        description="Active reconnaissance actions executed through the gateway.",
        execution_class=ExecutionClass.ACTIVE,
        risk_tier=2,
        approval_policy="gateway_per_action",
        preconditions=["authorization_present"],
        tool_methods=["nmap", "nmap"],
        produces_evidence=True,
        evidence_kinds=["job_output"],
        progress_signals=["new_assets", "new_services"],
    )
    assert manifest.tool_methods == ["nmap"]
    assert manifest.approval_policy.value == "gateway_per_action"

    with pytest.raises(ValidationError):
        CapabilityManifest(
            id="recon_active",
            domain=CapabilityDomain.RECON,
            description="Evidence kinds require the evidence flag.",
            evidence_kinds=["job_output"],
        )
    with pytest.raises(ValidationError):
        CapabilityManifest(
            id="Bad-Id",
            domain=CapabilityDomain.RECON,
            description="Invalid id.",
        )

    limits = AgentBudgetLimits(
        max_turns=5,
        max_tool_calls=2,
        max_tokens=1000,
        max_child_agents=2,
        max_delegation_depth=1,
    )
    assert limits.max_child_agents == 2
    with pytest.raises(ValidationError):
        AgentBudgetLimits(max_child_agents=-1)
    with pytest.raises(ValidationError):
        AgentBudgetLimits(max_child_agents=0, max_delegation_depth=1)


def test_finish_action_outcome_and_reason_must_match() -> None:
    completed = FinishAction(
        outcome="completed",
        reason=OutcomeReason.OBJECTIVE_SATISFIED,
        summary="Goal met.",
    )
    assert completed.outcome == "completed"

    stopped = FinishAction(
        outcome="terminated",
        reason=OutcomeReason.NO_PROGRESS,
        summary="No new evidence after repeated attempts.",
    )
    assert stopped.reason is OutcomeReason.NO_PROGRESS

    with pytest.raises(ValidationError):
        FinishAction(
            outcome="completed",
            reason=OutcomeReason.BUDGET_EXHAUSTED,
            summary="Mismatched completion reason.",
        )
    with pytest.raises(ValidationError):
        FinishAction(
            outcome="terminated",
            reason=OutcomeReason.OBJECTIVE_SATISFIED,
            summary="Mismatched termination reason.",
        )


def test_campaign_state_update_only_allows_mutable_keys() -> None:
    update = UpdateCampaignStateAction(
        updates={"gaps": [{"code": "missing_research", "description": "No research yet."}]},
        expected_version=1,
    )
    assert "gaps" in update.updates

    with pytest.raises(ValidationError):
        UpdateCampaignStateAction(updates={})
    with pytest.raises(ValidationError):
        UpdateCampaignStateAction(updates={"objective": "replace goal"})
    with pytest.raises(ValidationError):
        UpdateCampaignStateAction(updates={"constraints": {}})


def test_handoff_payloads_and_messages_validate() -> None:
    payload = parse_handoff_payload(
        {
            "kind": "recon_summary",
            "asset_count": 2,
            "service_count": 3,
            "gap_codes": ["missing_dns"],
        }
    )
    assert isinstance(payload, ReconSummaryPayload)

    with pytest.raises(ValidationError):
        parse_handoff_payload({"kind": "unknown_handoff"})

    message = AgentMessage(
        campaign_id="campaign-1",
        from_session_id="session-1",
        to_agent_id="research",
        kind="handoff",
        payload={"note": "ready"},
    )
    assert message.to_agent_id == "research"

    with pytest.raises(ValidationError):
        AgentMessage(
            campaign_id="campaign-1",
            from_session_id="session-1",
            kind="status",
        )

    await_action = parse_agent_action(
        {"action_type": "await_result", "target_session_id": "session-2"}
    )
    assert isinstance(await_action, AwaitResultAction)
    with pytest.raises(ValidationError):
        parse_agent_action({"action_type": "await_result"})


def test_campaign_state_and_entity_links_roundtrip() -> None:
    state = CampaignState(
        campaign_id="campaign-1",
        objective="Assess the authorized web target.",
        success_criteria=["Document exposed services"],
        hypotheses=[],
        gaps=[
            CampaignGap(
                code="missing_recon",
                description="No recon evidence yet.",
                suggested_capability_id="recon_passive",
            )
        ],
        completed_capabilities=["recon_passive"],
    )
    assert state.gaps[0].code == "missing_recon"
    assert CampaignState.model_validate(state.model_dump()).campaign_id == "campaign-1"

    link = EntityLink(
        from_ref=EntityRef(entity_type=EntityType.FINDING, entity_id="finding-1"),
        relation=RelationType.HAS_EVIDENCE,
        to_ref=EntityRef(entity_type=EntityType.EVIDENCE, entity_id="evidence-1"),
        evidence_ids=["evidence-1"],
        confidence=0.9,
    )
    assert link.from_ref.key == "finding:finding-1"
    assert link.to_ref.key == "evidence:evidence-1"
