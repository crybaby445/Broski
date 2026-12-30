from __future__ import annotations

import json
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.agents.capability_executor import execute_capability
from broski.agents.capability_supervisor import run_capability_supervisor
from broski.agents.contracts import ActionType, AgentBudgetLimits
from broski.agents.master import list_plan_task_types
from broski.agents.providers.base import LLMMessage, LLMProvider, LLMResponse
from broski.agents.registry import AGENT_REGISTRY
from broski.agents.runtime import run_agent_session
from broski.agents.workflow_presets import (
    PLAN_TASK_CAPABILITIES,
    get_workflow_preset,
    list_workflow_presets,
    run_workflow_preset,
)
from broski.core.config import Settings
from broski.core.errors import BroskiError, ValidationError
from broski.db.models import (
    ApprovalRequest,
    Evidence,
    ExploitationRequest,
    Finding,
    Job,
    Report,
    ResearchItem,
)
from broski.domain import agent_campaigns as campaigns_service
from broski.domain import capabilities as capability_service
from broski.domain import findings as findings_service
from broski.domain import ingestion as ingestion_service
from broski.domain import inventory as inventory_service
from broski.domain import projects as project_service
from broski.domain import research as research_service
from broski.domain import validation as validation_service


class ScriptedProvider(LLMProvider):
    name = "scripted-phase5"
    model = "scripted-phase5-model"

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
            usage={"total_tokens": 8},
        )


class CapabilityPipelineProvider(LLMProvider):
    name = "capability-pipeline"
    model = "capability-pipeline-model"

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
            action = self._delegate("recon_agent", "c-recon")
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
            kind = handoff.get("kind")
            if kind == "recon_summary":
                if int(handoff.get("asset_count") or 0) > 0:
                    action = self._delegate("research_agent", "c-research")
                else:
                    action = self._delegate("reporting_agent", "c-report")
            elif kind == "research_items":
                action = self._delegate("validation_agent", "c-validation")
            elif kind == "validation_verdicts":
                action = self._delegate("analysis_agent", "c-analysis")
            elif kind == "analysis_summary":
                action = self._delegate("reporting_agent", "c-report")
            elif kind == "report_input":
                action = {
                    "action_type": "update_campaign_state",
                    "updates": {
                        "completed_capabilities": list(
                            dict.fromkeys(
                                [
                                    *(state.get("completed_capabilities") or []),
                                    "recon_agent",
                                    "research_agent",
                                    "validation_agent",
                                    "analysis_agent",
                                    "reporting_agent",
                                ]
                            )
                        ),
                        "gaps": [],
                    },
                }
            else:
                action = self._finish("unexpected handoff")
        elif (
            last.get("action_type") == "update_campaign_state"
            and last.get("status") == "succeeded"
        ):
            action = self._finish("standard pipeline complete")
        else:
            action = self._finish("no further action")
        self.decisions.append(str(action.get("action_type")))
        return LLMResponse(
            text=json.dumps(action),
            provider=self.name,
            model=self.model,
            usage={"total_tokens": 9},
        )

    def _delegate(self, agent_id: str, correlation_id: str) -> dict[str, Any]:
        return {
            "action_type": "delegate",
            "target_agent_id": agent_id,
            "goal": f"Run {agent_id} capability for campaign",
            "correlation_id": correlation_id,
            "context": {"mode": "capability_pipeline"},
            "budget_grant": {"max_turns": 2},
        }

    def _finish(self, note: str) -> dict[str, Any]:
        return {
            "action_type": "finish",
            "outcome": "completed",
            "reason": "objective_satisfied",
            "summary": f"Capability supervisor finished ({note}).",
        }


def _project(
    session: Session,
    name: str = "Phase 5 Lab",
    *,
    auth: bool = False,
    exploit_mode: str = "copilot",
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
            approval_reference="PHASE5-1",
            authorized_targets=["127.0.0.1/32"],
            exploitation_mode=exploit_mode,
            exploitation_mode_confirm=exploit_mode == "auto",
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
            methods=["exploit_poc", "vuln_scan"],
            confirm=True,
        )
    return project.id


def _seed_asset_service(
    session: Session,
    project_id: str,
    *,
    identifier: str = "app.example.test",
    product: str = "Apache Tomcat",
    version: str = "9.0.0",
) -> None:
    asset = inventory_service.upsert_asset(
        session,
        project_id=project_id,
        identifier=identifier,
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
        product=product,
        version=version,
    )
    session.commit()


def _seed_finding(
    session: Session, settings: Settings, project_id: str
) -> list[Finding]:
    csv_content = (
        b"title,description,severity,cwe,cvss_score,asset,port,protocol,evidence\n"
        b"Reflected XSS in search,XSS in q parameter,medium,CWE-79,6.1,"
        b"app.example.test,443,tcp,response reflects payload\n"
    )
    ingestion_service.ingest_report(
        session,
        data_dir=settings.app.data_dir,
        actor_id="tester",
        project_id=project_id,
        filename="phase5-findings.csv",
        content=csv_content,
    )
    session.commit()
    return findings_service.list_findings(session, project_id=project_id)


def _seed_research_item(
    session: Session, project_id: str
) -> ResearchItem:
    item = research_service.upsert_research_item(
        session,
        actor_id="tester",
        project_id=project_id,
        research_type="vulnerability",
        title="Apache Tomcat PUT enabled",
        summary="Tomcat version suggests potential PUT misconfiguration.",
        cve_refs=["CVE-2017-12617"],
        cwe_refs=["CWE-434"],
        severity="high",
        confidence="medium",
        known_exploitation="public_poc",
        source="phase5_seed",
        asset_identifier="app.example.test",
        port=443,
        protocol="tcp",
        product="Apache Tomcat",
        version="9.0.0",
        details={"knowledge_key": "tomcat-cve-2017-12617"},
    )
    session.commit()
    return item


def _count(session: Session, model: Any, project_id: str) -> int:
    return len(list(session.scalars(select(model).where(model.project_id == project_id))))


def test_capability_preconditions_and_hard_exploitation_gate(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session, "Phase 5 Preconditions")
    empty_project = project_service.get_project(session, project_id)
    assert empty_project.id == project_id

    for capability_id, expected_missing in (
        ("research_intelligence", "recon_context_present"),
        ("validation_evidence", "research_items_present"),
        ("analysis_findings", "findings_present"),
        ("exploitation_sweep", "confirmed_validation_record"),
    ):
        with pytest.raises(BroskiError) as exc_info:
            execute_capability(
                session,
                settings=settings,
                project_id=project_id,
                capability_id=capability_id,
                actor_id="tester",
            )
        assert exc_info.value.code == "capability_precondition_failed"
        details = exc_info.value.details or {}
        assert capability_id == details.get("capability_id")
        assert expected_missing in (details.get("missing_preconditions") or [])
    with pytest.raises(ValidationError) as exc_info:
        execute_capability(
            session,
            settings=settings,
            project_id=project_id,
            capability_id="recon_passive",
            actor_id="tester",
        )
    assert exc_info.value.code == "capability_requires_gateway"
    assert _count(session, ExploitationRequest, project_id) == 0
    assert _count(session, Job, project_id) == 0

    exploit_project_id = _project(session, "Phase 5 Exploit Gate", auth=True)
    research_item = research_service.upsert_research_item(
        session,
        actor_id="tester",
        project_id=exploit_project_id,
        research_type="vulnerability",
        title="Apache httpd traversal",
        summary="Known traversal candidate.",
        cve_refs=["CVE-2021-41773"],
        cwe_refs=["CWE-22"],
        severity="high",
        confidence="high",
        known_exploitation="public_poc",
        source="phase5_seed",
        asset_identifier="127.0.0.1",
        port=80,
        protocol="tcp",
        product="Apache httpd",
        version="2.4.49",
        details={"knowledge_key": "httpd-cve-2021-41773"},
    )
    with pytest.raises(BroskiError) as exc_info:
        execute_capability(
            session,
            settings=settings,
            project_id=exploit_project_id,
            capability_id="exploitation_sweep",
            actor_id="tester",
        )
    assert exc_info.value.code == "capability_precondition_failed"
    assert "confirmed_validation_record" in (
        (exc_info.value.details or {}).get("missing_preconditions") or []
    )
    assert _count(session, ExploitationRequest, exploit_project_id) == 0

    validation_service.record_validation_result(
        session,
        actor_id="tester",
        project_id=exploit_project_id,
        research_item=research_item,
        verdict="confirmed",
        confidence="high",
        rationale="Confirmed in Phase 5 test.",
        evidence_ids=[],
        finding_ids=[],
    )
    session.commit()
    result = execute_capability(
        session,
        settings=settings,
        project_id=exploit_project_id,
        capability_id="exploitation_sweep",
        actor_id="tester",
    )
    payload = result.handoff.model_dump(mode="json")
    assert payload["kind"] == "exploitation_candidates"
    assert payload["pending_count"] == 1
    assert len(payload["request_ids"]) == 1
    requests = list(
        session.scalars(
            select(ExploitationRequest).where(
                ExploitationRequest.project_id == exploit_project_id
            )
        )
    )
    assert len(requests) == 1
    assert requests[0].status == "pending_approval"
    assert _count(session, Job, exploit_project_id) == 0


def test_workflow_presets_linear_nonlinear_parity_and_capability_mapping(
    session: Session, settings: Settings
) -> None:
    presets = {preset.id: preset for preset in list_workflow_presets()}
    assert {
        "standard_assessment",
        "recon_research",
        "recon_research_recon",
        "research_repeat",
        "analysis_report",
        "recon_report",
        "exploitation_review",
    }.issubset(presets)
    assert get_workflow_preset("recon_report").steps[-1].capability_id == "reporting_draft"
    plan_task_types = {item["task_type"] for item in list_plan_task_types()}
    assert plan_task_types - {"agent_loop"} <= set(PLAN_TASK_CAPABILITIES)
    for task_type in plan_task_types - {"agent_loop"}:
        capability = capability_service.get_capability(
            PLAN_TASK_CAPABILITIES[task_type]
        )
        assert capability is not None

    project_id = _project(session, "Phase 5 Presets")
    _seed_asset_service(session, project_id)
    _seed_finding(session, settings, project_id)
    standard = run_workflow_preset(
        session,
        settings=settings,
        project_id=project_id,
        preset_id="standard_assessment",
        actor_id="tester",
    )
    assert standard.status == "completed"
    assert standard.steps[0].capability_id == "recon_analysis"
    assert standard.steps[-1].capability_id == "reporting_draft"
    assert standard.steps[-1].handoff is not None
    assert standard.steps[-1].handoff["kind"] == "report_input"
    assert standard.steps[0].handoff is not None
    assert standard.steps[0].handoff["asset_count"] == 1
    assert standard.steps[0].handoff["service_count"] == 1
    snapshots = [step.capability_id for step in standard.steps]
    assert "reporting_draft" in snapshots
    reports = list(session.scalars(select(Report).where(Report.project_id == project_id)))
    assert len(reports) == 1
    assert reports[0].status == "draft"

    recon_report = run_workflow_preset(
        session,
        settings=settings,
        project_id=project_id,
        preset_id="recon_report",
        actor_id="tester",
    )
    assert [step.capability_id for step in recon_report.steps] == [
        "recon_analysis",
        "reporting_draft",
    ]
    assert recon_report.executed_count == 2
    assert "validation_evidence" not in [
        step.capability_id for step in recon_report.steps
    ]

    recon_twice = run_workflow_preset(
        session,
        settings=settings,
        project_id=project_id,
        preset_id="recon_research_recon",
        actor_id="tester",
    )
    assert [step.capability_id for step in recon_twice.steps] == [
        "recon_analysis",
        "research_intelligence",
        "recon_analysis",
    ]
    assert recon_twice.executed_count == 3

    repeated_research = run_workflow_preset(
        session,
        settings=settings,
        project_id=project_id,
        preset_id="research_repeat",
        actor_id="tester",
    )
    assert [step.capability_id for step in repeated_research.steps] == [
        "research_intelligence",
        "research_intelligence",
    ]
    assert repeated_research.executed_count == 2

    empty_project = _project(session, "Phase 5 Empty Preset")
    empty_result = run_workflow_preset(
        session,
        settings=settings,
        project_id=empty_project,
        preset_id="standard_assessment",
        actor_id="tester",
    )
    assert empty_result.status == "completed"
    statuses = {step.capability_id: step.status for step in empty_result.steps}
    assert statuses["recon_analysis"] in ("succeeded", "partial")
    assert statuses["research_intelligence"] == "skipped"
    assert statuses["validation_evidence"] == "skipped"
    assert statuses["analysis_findings"] == "skipped"
    assert statuses["evidence_review"] in ("completed", "succeeded")
    assert statuses["reporting_draft"] in ("completed", "succeeded")
    assert empty_result.skipped_count == 3
    assert _count(session, Report, empty_project) == 1


def test_capability_backed_definitions_and_active_approval_gate(
    session: Session, settings: Settings
) -> None:
    for definition_id, expected_capability in (
        ("recon_agent", "recon_analysis"),
        ("analysis_agent", "analysis_findings"),
        ("research_agent", "research_intelligence"),
        ("validation_agent", "validation_evidence"),
        ("evidence_agent", "evidence_review"),
        ("exploitation_agent", "exploitation_sweep"),
        ("reporting_agent", "reporting_draft"),
    ):
        definition = AGENT_REGISTRY.get_definition(definition_id)
        assert definition is not None
        assert expected_capability in definition.allowed_capabilities
        assert definition.allow_delegation is False
    recon_definition = AGENT_REGISTRY.get_definition("recon_agent")
    assert recon_definition is not None
    assert ActionType.REQUEST_TOOL in recon_definition.allowed_actions
    assert "recon_consequential" in recon_definition.allowed_capabilities

    project_id = _project(session, "Phase 5 Active Gate", auth=True)
    campaign = campaigns_service.create_campaign(
        session,
        project_id=project_id,
        actor_id="tester",
        objective="Active tool capability gate",
        budget_limits=AgentBudgetLimits(
            max_turns=4,
            max_tool_calls=2,
            max_tokens=1000,
            max_runtime_seconds=60,
            max_child_agents=0,
            max_delegation_depth=0,
            max_concurrent_tasks=1,
        ),
    )
    recon_session = campaigns_service.create_agent_session(
        session,
        campaign_id=campaign.id,
        actor_id="tester",
        agent_definition_id="recon_agent",
        goal="Request approval-gated scan",
    )
    provider = ScriptedProvider(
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
    paused = run_agent_session(
        session,
        settings=settings,
        session_id=recon_session.id,
        actor_id="tester",
        provider=provider,
    )
    assert paused.status == "waiting_approval"
    assert paused.suspension_reason == "approval_required"
    actions = campaigns_service.list_actions(session, session_id=recon_session.id)
    assert len(actions) == 1
    assert actions[0].status == "suspended"
    assert actions[0].tool_job_id is not None
    assert actions[0].approval_request_id is not None
    job = session.get(Job, actions[0].tool_job_id)
    assert job is not None
    assert job.status == "pending_approval"
    approval = session.get(ApprovalRequest, actions[0].approval_request_id)
    assert approval is not None
    assert approval.status == "pending"
    assert _count(session, Evidence, project_id) == 0


def test_supervisor_orchestrates_capability_pipeline_and_skips_optional_steps(
    session: Session, settings: Settings
) -> None:
    project_id = _project(session, "Phase 5 Supervisor Pipeline")
    _seed_asset_service(session, project_id, product="Apache Tomcat", version="9.0.0")
    _seed_finding(session, settings, project_id)
    _seed_research_item(session, project_id)
    evidence_before = _count(session, Evidence, project_id)
    provider = CapabilityPipelineProvider()
    result = run_capability_supervisor(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        objective="Run standard capability assessment pipeline",
        provider=provider,
    )
    assert result.status == "completed"
    assert result.outcome == "completed"
    campaign = campaigns_service.get_campaign(session, result.campaign_id)
    children = [
        item
        for item in campaigns_service.list_sessions(session, campaign_id=campaign.id)
        if item.parent_session_id == result.id
    ]
    assert {item.agent_definition_id for item in children} == {
        "recon_agent",
        "research_agent",
        "validation_agent",
        "analysis_agent",
        "reporting_agent",
    }
    assert all(item.status == "completed" for item in children)
    parent_actions = campaigns_service.list_actions(session, session_id=result.id)
    await_results = [
        action for action in parent_actions if action.action_type == "await_result"
    ]
    handoff_kinds = [
        (action.result or {}).get("payload", {}).get("kind")
        for action in await_results
    ]
    assert handoff_kinds == [
        "recon_summary",
        "research_items",
        "validation_verdicts",
        "analysis_summary",
        "report_input",
    ]
    reports = list(session.scalars(select(Report).where(Report.project_id == project_id)))
    assert len(reports) == 1
    assert reports[0].status == "draft"
    assert _count(session, Job, project_id) == 0
    assert _count(session, ApprovalRequest, project_id) == 0
    assert _count(session, Evidence, project_id) == evidence_before

    skip_project = _project(session, "Phase 5 Supervisor Skip")
    skip_provider = CapabilityPipelineProvider()
    skipped = run_capability_supervisor(
        session,
        settings=settings,
        project_id=skip_project,
        actor_id="tester",
        objective="Skip research and validation when no assets",
        provider=skip_provider,
    )
    assert skipped.status == "completed"
    skip_campaign = campaigns_service.get_campaign(session, skipped.campaign_id)
    skip_children = [
        item
        for item in campaigns_service.list_sessions(
            session, campaign_id=skip_campaign.id
        )
        if item.parent_session_id == skipped.id
    ]
    assert {item.agent_definition_id for item in skip_children} == {
        "recon_agent",
        "reporting_agent",
    }
    assert _count(session, Report, skip_project) == 1
