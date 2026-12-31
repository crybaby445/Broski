"""JSON API routes for projects, authorization, scope rules, policy, and audit."""

from __future__ import annotations

import os
from typing import Any

from fastapi import APIRouter, Depends, File, Query, Request, UploadFile, status
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session

from broski.agents.capability_supervisor import (
    create_goal_campaign,
    drive_capability_supervisor_session,
    resume_goal_campaign,
)
from broski.agents.contracts import AgentBudgetLimits
from broski.agents.loop import LoopSummary, resume_recon_loop, run_recon_loop
from broski.agents.master import (
    create_assessment_plan,
    list_plan_task_types,
    resume_assessment_plan,
)
from broski.agents.orchestrator import AnalysisSummary, run_project_analysis
from broski.agents.providers import LLMProvider
from broski.agents.recon_specialists import run_recon_analysis_suite
from broski.agents.research_specialists import run_research_analysis_suite
from broski.agents.runtime import resume_agent_session
from broski.agents.skills import list_skill_summaries
from broski.agents.validation_specialists import run_validation_analysis_suite
from broski.api.deps import get_actor_id, get_llm_provider, get_session, get_settings
from broski.api.schemas import (
    AgentCampaignCreate,
    AgentCapabilityResponse,
    AgentRunResponse,
    AnalysisSummaryResponse,
    ApprovalDecision,
    ApprovalResponse,
    AssessmentCancelRequest,
    AssessmentCreate,
    AssessmentResponse,
    AssetResponse,
    AuditEventResponse,
    AuthorizationResponse,
    AuthorizationUpsert,
    AutonomousReconRequest,
    EvidenceResponse,
    EvidenceValidationUpdate,
    ExploitArtifactDecisionRequest,
    ExploitArtifactExecuteRequest,
    ExploitArtifactQuarantineRequest,
    ExploitationDecisionRequest,
    ExploitationModeUpdate,
    ExploitationOutcomeRequest,
    ExploitationRequestCreate,
    ExploitationRequestResponse,
    FindingResponse,
    FindingValidationUpdate,
    IngestResponse,
    JobResponse,
    LabCommandRequest,
    LLMConfigResponse,
    LoopRunResponse,
    NucleiTemplateCatalogResponse,
    NucleiTemplateResponse,
    PlanCheckpointResponse,
    PlanCreateRequest,
    PlanResponse,
    PlanTaskTypeResponse,
    PolicyEvaluateRequest,
    ProjectCloneRequest,
    ProjectCreate,
    ProjectMemberCreateRequest,
    ProjectMemberResponse,
    ProjectMemberUpdateRequest,
    ProjectPreflightRequest,
    ProjectResponse,
    ProjectSummaryResponse,
    ProjectUpdate,
    ReconCoverageResponse,
    ReconEndpointResponse,
    ReconLeadResponse,
    ReconLoopRequest,
    ReconSuiteResponse,
    ReportApproveRequest,
    ReportCreateRequest,
    ReportPublishRequest,
    ReportResponse,
    ResearchItemResponse,
    ResearchSuiteResponse,
    RiskAssessmentResponse,
    ScopeRuleCreate,
    ScopeRuleResponse,
    ServiceResponse,
    SkillResponse,
    ToolJobRequest,
    ToolSpecResponse,
    UserCreatedResponse,
    UserCreateRequest,
    UserResponse,
    UserUpdateRequest,
    ValidationRecordResponse,
    ValidationSuiteResponse,
)
from broski.core.config import Settings
from broski.core.errors import BroskiError, NotFoundError, ValidationError
from broski.db.models import (
    AgentRun,
    ApprovalRequest,
    Assessment,
    AssessmentPlan,
    AssessmentProject,
    Asset,
    AuditEvent,
    Evidence,
    Finding,
    Job,
    LoopRun,
    Report,
    RiskAssessment,
    ScopeRule,
    Service,
)
from broski.domain import acl
from broski.domain import agent_blackboard as agent_blackboard_service
from broski.domain import agent_campaigns as agent_campaigns_service
from broski.domain import agent_messages as agent_messages_service
from broski.domain import assessments as assessments_service
from broski.domain import evidence as evidence_service
from broski.domain import exploit_artifact_execution as artifact_execution_service
from broski.domain import exploit_review as exploit_review_service
from broski.domain import exploitation as exploitation_service
from broski.domain import findings as findings_service
from broski.domain import ingestion as ingestion_service
from broski.domain import inventory as inventory_service
from broski.domain import jobs as job_service
from broski.domain import loops as loops_service
from broski.domain import plans as plans_service
from broski.domain import projects as project_service
from broski.domain import recon as recon_service
from broski.domain import reports as reports_service
from broski.domain import research as research_service
from broski.domain import summary as summary_service
from broski.domain import users as users_service
from broski.domain import validation as validation_service
from broski.domain.agent_trace import (
    agent_session_trace,
    campaign_approvals,
    campaign_audit_events,
    campaign_budget_trace,
    campaign_trace,
    provenance_graph,
)
from broski.domain.audit import list_audit_events, record_audit_event
from broski.domain.capabilities import list_capabilities
from broski.domain.exploit_catalog import catalog_snapshot
from broski.domain.llm_budget import (
    AssessmentBudgetProvider,
    ledger_for_assessment,
    save_assessment_budget_usage,
)
from broski.domain.nuclei_templates import discover_nuclei_templates
from broski.domain.pdf import markdown_to_pdf
from broski.domain.policy import TOOL_SPECS, PolicyDecision, PolicyEngine
from broski.tools import gateway
from broski.tools.adapters.external import resolve_repo_path

router = APIRouter(prefix="/api")


@router.get("/methods", response_model=list[ToolSpecResponse])
def list_methods() -> list[ToolSpecResponse]:
    return [
        ToolSpecResponse(
            name=spec.name,
            tier=int(spec.tier),
            requires_approval=spec.requires_approval,
            implemented=spec.implemented,
            description=spec.description,
        )
        for spec in TOOL_SPECS.values()
    ]


@router.get("/projects/{project_id}/agent-campaigns/{campaign_id}/trace")
def get_agent_campaign_trace(
    project_id: str,
    campaign_id: str,
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    campaign = agent_campaigns_service.get_campaign(session, campaign_id)
    if campaign.project_id != project_id:
        raise NotFoundError(
            f"Agent campaign '{campaign_id}' not found in project '{project_id}'",
            code="agent_campaign_not_found",
        )
    return campaign_trace(session, campaign_id)


def _load_campaign_for_project(session: Session, *, project_id: str, campaign_id: str) -> Any:
    campaign = agent_campaigns_service.get_campaign(session, campaign_id)
    if campaign.project_id != project_id:
        raise NotFoundError(
            f"Agent campaign '{campaign_id}' not found in project '{project_id}'",
            code="agent_campaign_not_found",
        )
    return campaign


@router.get("/projects/{project_id}/agent-campaigns")
def list_agent_campaigns(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[dict[str, Any]]:
    project_service.get_project(session, project_id)
    return [
        agent_campaigns_service.campaign_snapshot(campaign)
        for campaign in agent_campaigns_service.list_campaigns(session, project_id=project_id)
    ]


@router.post(
    "/projects/{project_id}/agent-campaigns",
    status_code=status.HTTP_201_CREATED,
)
def create_agent_campaign_endpoint(
    project_id: str,
    payload: AgentCampaignCreate,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> dict[str, Any]:
    project_service.get_project(session, project_id)
    budget_limits = None
    if payload.budget is not None:
        budget_limits = AgentBudgetLimits.model_validate(payload.budget.model_dump())
    campaign, supervisor = create_goal_campaign(
        session,
        project_id=project_id,
        actor_id=actor_id,
        objective=payload.objective,
        success_criteria=payload.success_criteria or None,
        constraints=dict(payload.constraints),
        budget_limits=budget_limits,
        no_progress_threshold=payload.no_progress_threshold,
        no_progress_action=payload.no_progress_action,
        allowed_agents=payload.allowed_agents,
    )
    if payload.start:
        drive_capability_supervisor_session(
            session,
            settings=settings,
            campaign=campaign,
            agent_session=supervisor,
            actor_id=actor_id,
            provider=provider,
        )
    return campaign_trace(session, campaign.id)


@router.post("/projects/{project_id}/agent-campaigns/{campaign_id}/pause")
def pause_agent_campaign_endpoint(
    project_id: str,
    campaign_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> dict[str, Any]:
    _load_campaign_for_project(session, project_id=project_id, campaign_id=campaign_id)
    agent_campaigns_service.pause_agent_campaign(
        session, campaign_id=campaign_id, actor_id=actor_id
    )
    return campaign_trace(session, campaign_id)


@router.post("/projects/{project_id}/agent-campaigns/{campaign_id}/cancel")
def cancel_agent_campaign_endpoint(
    project_id: str,
    campaign_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> dict[str, Any]:
    _load_campaign_for_project(session, project_id=project_id, campaign_id=campaign_id)
    agent_campaigns_service.cancel_agent_campaign(
        session, campaign_id=campaign_id, actor_id=actor_id
    )
    return campaign_trace(session, campaign_id)


@router.post("/projects/{project_id}/agent-campaigns/{campaign_id}/resume")
def resume_agent_campaign_endpoint(
    project_id: str,
    campaign_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> dict[str, Any]:
    _load_campaign_for_project(session, project_id=project_id, campaign_id=campaign_id)
    resume_goal_campaign(
        session,
        settings=settings,
        campaign_id=campaign_id,
        actor_id=actor_id,
        provider=provider,
    )
    return campaign_trace(session, campaign_id)


@router.post("/projects/{project_id}/agent-campaigns/{campaign_id}/acknowledge-review")
def acknowledge_agent_campaign_review_endpoint(
    project_id: str,
    campaign_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> dict[str, Any]:
    _load_campaign_for_project(session, project_id=project_id, campaign_id=campaign_id)
    agent_campaigns_service.acknowledge_campaign_review(
        session, campaign_id=campaign_id, actor_id=actor_id
    )
    return campaign_trace(session, campaign_id)


def _load_session_for_campaign(
    session: Session,
    *,
    project_id: str,
    campaign_id: str,
    session_id: str,
) -> Any:
    _load_campaign_for_project(session, project_id=project_id, campaign_id=campaign_id)
    agent_session = agent_campaigns_service.get_session(session, session_id)
    if agent_session.campaign_id != campaign_id:
        raise NotFoundError(
            f"Agent session '{session_id}' not found in campaign '{campaign_id}'",
            code="agent_session_not_found",
        )
    return agent_session


@router.get("/projects/{project_id}/agent-campaigns/{campaign_id}")
def get_agent_campaign_endpoint(
    project_id: str,
    campaign_id: str,
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    campaign = _load_campaign_for_project(session, project_id=project_id, campaign_id=campaign_id)
    return agent_campaigns_service.campaign_snapshot(campaign)


@router.get("/projects/{project_id}/agent-campaigns/{campaign_id}/sessions")
def list_agent_sessions_endpoint(
    project_id: str,
    campaign_id: str,
    session: Session = Depends(get_session),
) -> list[dict[str, Any]]:
    _load_campaign_for_project(session, project_id=project_id, campaign_id=campaign_id)
    return [
        agent_campaigns_service.session_snapshot(agent_session)
        for agent_session in agent_campaigns_service.list_sessions(session, campaign_id=campaign_id)
    ]


@router.get("/projects/{project_id}/agent-campaigns/{campaign_id}/sessions/{session_id}")
def get_agent_session_endpoint(
    project_id: str,
    campaign_id: str,
    session_id: str,
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    _load_session_for_campaign(
        session,
        project_id=project_id,
        campaign_id=campaign_id,
        session_id=session_id,
    )
    return agent_session_trace(session, session_id)


@router.post("/projects/{project_id}/agent-campaigns/{campaign_id}/sessions/{session_id}/pause")
def pause_agent_session_endpoint(
    project_id: str,
    campaign_id: str,
    session_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> dict[str, Any]:
    _load_session_for_campaign(
        session,
        project_id=project_id,
        campaign_id=campaign_id,
        session_id=session_id,
    )
    agent_campaigns_service.pause_agent_session(session, session_id=session_id, actor_id=actor_id)
    return agent_session_trace(session, session_id)


@router.post("/projects/{project_id}/agent-campaigns/{campaign_id}/sessions/{session_id}/cancel")
def cancel_agent_session_endpoint(
    project_id: str,
    campaign_id: str,
    session_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> dict[str, Any]:
    _load_session_for_campaign(
        session,
        project_id=project_id,
        campaign_id=campaign_id,
        session_id=session_id,
    )
    agent_campaigns_service.cancel_agent_session(session, session_id=session_id, actor_id=actor_id)
    return agent_session_trace(session, session_id)


@router.post("/projects/{project_id}/agent-campaigns/{campaign_id}/sessions/{session_id}/resume")
def resume_agent_session_endpoint(
    project_id: str,
    campaign_id: str,
    session_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> dict[str, Any]:
    _load_session_for_campaign(
        session,
        project_id=project_id,
        campaign_id=campaign_id,
        session_id=session_id,
    )
    resume_agent_session(
        session,
        settings=settings,
        session_id=session_id,
        actor_id=actor_id,
        provider=provider,
    )
    return agent_session_trace(session, session_id)


@router.get("/projects/{project_id}/agent-campaigns/{campaign_id}/messages")
def list_agent_campaign_messages_endpoint(
    project_id: str,
    campaign_id: str,
    status_filter: str | None = Query(default=None, alias="status"),
    kind: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    session: Session = Depends(get_session),
) -> list[dict[str, Any]]:
    _load_campaign_for_project(session, project_id=project_id, campaign_id=campaign_id)
    messages = agent_messages_service.list_messages(session, campaign_id=campaign_id, limit=limit)
    if status_filter is not None:
        messages = [item for item in messages if item.status == status_filter]
    if kind is not None:
        messages = [item for item in messages if item.kind == kind]
    return [agent_messages_service.message_snapshot(item) for item in messages]


@router.get("/projects/{project_id}/agent-campaigns/{campaign_id}/blackboard")
def list_agent_campaign_blackboard_endpoint(
    project_id: str,
    campaign_id: str,
    namespace: str | None = Query(default=None),
    session: Session = Depends(get_session),
) -> list[dict[str, Any]]:
    _load_campaign_for_project(session, project_id=project_id, campaign_id=campaign_id)
    return [
        agent_blackboard_service.blackboard_snapshot(entry)
        for entry in agent_blackboard_service.list_blackboard_entries(
            session, campaign_id=campaign_id, namespace=namespace
        )
    ]


@router.get("/projects/{project_id}/agent-campaigns/{campaign_id}/budgets")
def get_agent_campaign_budgets_endpoint(
    project_id: str,
    campaign_id: str,
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    _load_campaign_for_project(session, project_id=project_id, campaign_id=campaign_id)
    return campaign_budget_trace(session, campaign_id)


@router.get("/projects/{project_id}/agent-campaigns/{campaign_id}/links")
def list_agent_campaign_links_endpoint(
    project_id: str,
    campaign_id: str,
    session: Session = Depends(get_session),
) -> list[dict[str, Any]]:
    _load_campaign_for_project(session, project_id=project_id, campaign_id=campaign_id)
    links: list[dict[str, Any]] = campaign_trace(session, campaign_id)["entity_links"]
    return links


@router.get("/projects/{project_id}/agent-campaigns/{campaign_id}/graph")
def get_agent_campaign_graph_endpoint(
    project_id: str,
    campaign_id: str,
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    _load_campaign_for_project(session, project_id=project_id, campaign_id=campaign_id)
    return provenance_graph(campaign_trace(session, campaign_id))


@router.get("/projects/{project_id}/agent-campaigns/{campaign_id}/approvals")
def list_agent_campaign_approvals_endpoint(
    project_id: str,
    campaign_id: str,
    session: Session = Depends(get_session),
) -> list[dict[str, Any]]:
    _load_campaign_for_project(session, project_id=project_id, campaign_id=campaign_id)
    return campaign_approvals(session, campaign_id)


@router.get(
    "/projects/{project_id}/agent-campaigns/{campaign_id}/audit",
    response_model=list[AuditEventResponse],
)
def get_agent_campaign_audit_endpoint(
    project_id: str,
    campaign_id: str,
    limit: int = Query(default=200, ge=1, le=1000),
    session: Session = Depends(get_session),
) -> list[AuditEvent]:
    _load_campaign_for_project(session, project_id=project_id, campaign_id=campaign_id)
    return campaign_audit_events(session, campaign_id, limit=limit)


@router.get("/agent-capabilities", response_model=list[AgentCapabilityResponse])
def list_agent_capabilities() -> list[AgentCapabilityResponse]:
    return [
        AgentCapabilityResponse.model_validate(item.model_dump(mode="json"))
        for item in list_capabilities()
    ]


@router.get("/nuclei/templates", response_model=NucleiTemplateCatalogResponse)
def list_nuclei_templates(
    tag: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    q: str | None = Query(default=None),
    settings: Settings = Depends(get_settings),
) -> NucleiTemplateCatalogResponse:
    catalog = discover_nuclei_templates(resolve_repo_path(settings.tools.nuclei_templates_dir))
    templates = catalog.templates
    if tag is not None and tag.strip():
        tag_filter = tag.strip().lower()
        templates = [item for item in templates if tag_filter in item.tags]
    if severity is not None and severity.strip():
        severity_filter = severity.strip().lower()
        templates = [item for item in templates if item.severity == severity_filter]
    if q is not None and q.strip():
        needle = q.strip().lower()
        templates = [
            item
            for item in templates
            if needle in item.id.lower()
            or needle in item.name.lower()
            or needle in item.description.lower()
            or any(needle in item_tag for item_tag in item.tags)
        ]
    return NucleiTemplateCatalogResponse(
        templates_dir=catalog.templates_dir,
        count=len(templates),
        templates=[
            NucleiTemplateResponse(
                id=item.id,
                name=item.name,
                severity=item.severity,
                tags=item.tags,
                description=item.description,
                path=item.path,
            )
            for item in templates
        ],
        warnings=catalog.warnings,
    )


@router.get("/users", response_model=list[UserResponse])
def list_users_endpoint(
    session: Session = Depends(get_session),
) -> list[UserResponse]:
    return [UserResponse.model_validate(user) for user in users_service.list_users(session)]


@router.post("/users", response_model=UserCreatedResponse, status_code=status.HTTP_201_CREATED)
def create_user_endpoint(
    payload: UserCreateRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> UserCreatedResponse:
    user, api_key = users_service.create_user(
        session,
        actor_id=actor_id,
        username=payload.username,
        role=payload.role,
        display_name=payload.display_name,
    )
    base = UserResponse.model_validate(user)
    return UserCreatedResponse(**base.model_dump(), api_key=api_key)


@router.get("/users/{user_id}", response_model=UserResponse)
def get_user_endpoint(
    user_id: str,
    session: Session = Depends(get_session),
) -> UserResponse:
    return UserResponse.model_validate(users_service.get_user(session, user_id))


@router.patch("/users/{user_id}", response_model=UserResponse)
def update_user_endpoint(
    user_id: str,
    payload: UserUpdateRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> UserResponse:
    user = users_service.update_user(
        session,
        actor_id=actor_id,
        user_id=user_id,
        role=payload.role,
        active=payload.active,
        display_name=payload.display_name,
    )
    return UserResponse.model_validate(user)


@router.post("/users/{user_id}/rotate-key", response_model=UserCreatedResponse)
def rotate_user_key_endpoint(
    user_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> UserCreatedResponse:
    user, api_key = users_service.rotate_api_key(session, actor_id=actor_id, user_id=user_id)
    base = UserResponse.model_validate(user)
    return UserCreatedResponse(**base.model_dump(), api_key=api_key)


@router.get("/skills", response_model=list[SkillResponse])
def list_skills(settings: Settings = Depends(get_settings)) -> list[SkillResponse]:
    return [
        SkillResponse.model_validate(summary.model_dump())
        for summary in list_skill_summaries(settings)
    ]


@router.get("/plan-task-types", response_model=list[PlanTaskTypeResponse])
def get_plan_task_types() -> list[PlanTaskTypeResponse]:
    return [PlanTaskTypeResponse.model_validate(item) for item in list_plan_task_types()]


@router.post(
    "/projects/{project_id}/plans",
    response_model=PlanResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_plan_endpoint(
    project_id: str,
    payload: PlanCreateRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> AssessmentPlan:
    with assessments_service.use_runnable_assessment(session, project_id, actor_id=actor_id):
        return create_assessment_plan(
            session,
            settings=settings,
            project_id=project_id,
            actor_id=actor_id,
            objective=payload.objective,
            max_tasks=payload.max_tasks,
            allow_recon_loop=payload.allow_recon_loop,
            background=payload.background,
            scheduled_for=payload.scheduled_for,
            orchestration_mode=payload.orchestration_mode,
            provider=provider,
        )


@router.get("/projects/{project_id}/summary", response_model=ProjectSummaryResponse)
def project_summary(
    project_id: str,
    session: Session = Depends(get_session),
) -> dict[str, object]:
    project_service.get_project(session, project_id)
    return summary_service.build_project_summary(session, project_id)


@router.get("/projects/{project_id}/plans", response_model=list[PlanResponse])
def list_project_plans(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[AssessmentPlan]:
    project_service.get_project(session, project_id)
    return plans_service.list_plans(session, project_id=project_id)


@router.post("/plans/{plan_id}/archive", response_model=PlanResponse)
def archive_plan_endpoint(
    plan_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> AssessmentPlan:
    return plans_service.archive_plan(session, plan_id=plan_id, actor_id=actor_id)


@router.get("/plans/{plan_id}/checkpoints", response_model=list[PlanCheckpointResponse])
def list_plan_checkpoints_endpoint(
    plan_id: str,
    session: Session = Depends(get_session),
) -> list[PlanCheckpointResponse]:
    plans_service.get_plan(session, plan_id)
    return [
        PlanCheckpointResponse.model_validate(checkpoint)
        for checkpoint in plans_service.list_plan_checkpoints(session, plan_id)
    ]


@router.get("/plans/{plan_id}", response_model=PlanResponse)
def get_plan(
    plan_id: str,
    session: Session = Depends(get_session),
) -> AssessmentPlan:
    return plans_service.get_plan(session, plan_id)


@router.post("/plans/{plan_id}/resume", response_model=PlanResponse)
def resume_plan_endpoint(
    plan_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> AssessmentPlan:
    return resume_assessment_plan(
        session,
        settings=settings,
        plan_id=plan_id,
        actor_id=actor_id,
        provider=provider,
    )


@router.post("/plans/{plan_id}/cancel", response_model=PlanResponse)
def cancel_plan_endpoint(
    plan_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> AssessmentPlan:
    return plans_service.cancel_plan(session, plan_id=plan_id, actor_id=actor_id)


@router.get("/config/llm", response_model=LLMConfigResponse)
def get_llm_config(settings: Settings = Depends(get_settings)) -> LLMConfigResponse:
    cfg = settings.llm
    api_key_present = bool(cfg.api_key_env and os.environ.get(cfg.api_key_env))
    return LLMConfigResponse(
        provider=cfg.provider,
        model=cfg.model,
        base_url=cfg.base_url,
        api_key_env=cfg.api_key_env,
        api_key_present=api_key_present,
        max_tokens=cfg.max_tokens,
        timeout_seconds=cfg.timeout_seconds,
        max_calls_per_analysis=cfg.max_calls_per_analysis,
        max_total_tokens_per_analysis=cfg.max_total_tokens_per_analysis,
    )


@router.get("/projects", response_model=list[ProjectResponse])
def list_projects(
    request: Request,
    session: Session = Depends(get_session),
) -> list[AssessmentProject]:
    auth = getattr(request.state, "auth", None)
    return acl.filter_accessible_projects(session, project_service.list_projects(session), auth)


@router.post("/projects/preflight")
def preflight_project_template(
    payload: ProjectPreflightRequest,
) -> dict[str, Any]:
    target_url = payload.target_url
    derived: dict[str, Any] = {}
    if target_url and target_url.strip():
        try:
            derived = project_service.derive_target_url_fields(target_url)
        except ValidationError as exc:
            return {
                "passed": False,
                "ready_to_start": False,
                "errors": [{"code": exc.code, "message": exc.message}],
                "warnings": [],
                "authorization": None,
                "scope_rule": None,
            }
    authorized_targets = list(payload.authorized_targets or derived.get("authorized_targets") or [])
    target_type = payload.target_type or derived.get("target_type")
    target_value = payload.target_value or derived.get("target_value")
    ports = payload.ports if payload.ports is not None else derived.get("ports")
    protocols = payload.protocols if payload.protocols is not None else derived.get("protocols")
    return project_service.preflight_template_setup(
        authorizer=payload.authorizer,
        approval_reference=payload.approval_reference,
        authorized_targets=authorized_targets,
        target_type=target_type,
        target_value=target_value,
        ports=ports,
        protocols=protocols,
        methods=payload.methods,
        exploitation_mode=payload.exploitation_mode,
        exploitation_mode_confirm=payload.exploitation_mode_confirm,
        default_max_tasks=payload.default_max_tasks,
    )


@router.post(
    "/projects",
    response_model=ProjectResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_project(
    payload: ProjectCreate,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> AssessmentProject:
    return project_service.create_project(
        session,
        actor_id=actor_id,
        name=payload.name,
        client=payload.client,
        owner_id=payload.owner_id,
        restrictions=payload.restrictions,
        schedule_start=payload.schedule_start,
        schedule_end=payload.schedule_end,
        description=payload.description,
        goal=payload.goal,
        default_max_tasks=payload.default_max_tasks,
        default_allow_recon_loop=payload.default_allow_recon_loop,
        default_orchestration_mode=payload.default_orchestration_mode,
        default_recon_approval_policy=payload.default_recon_approval_policy,
    )


@router.get("/projects/{project_id}", response_model=ProjectResponse)
def get_project(
    project_id: str,
    session: Session = Depends(get_session),
) -> AssessmentProject:
    return project_service.get_project(session, project_id)


@router.get(
    "/projects/{project_id}/assessments",
    response_model=list[AssessmentResponse],
)
def list_project_assessments(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[AssessmentResponse]:
    project_service.get_project(session, project_id)
    return [
        AssessmentResponse.model_validate(assessments_service.assessment_snapshot(item))
        for item in assessments_service.list_assessments(session, project_id=project_id)
    ]


@router.post(
    "/projects/{project_id}/assessments",
    response_model=AssessmentResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_assessment_endpoint(
    project_id: str,
    payload: AssessmentCreate,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> AssessmentResponse:
    assessment = assessments_service.create_assessment(
        session,
        project_id=project_id,
        actor_id=actor_id,
        objective=payload.objective,
        goals=payload.goals,
        label=payload.label,
        name=payload.name,
        exploitation_mode=payload.exploitation_mode,
        orchestration_mode=payload.orchestration_mode,
        max_tasks=payload.max_tasks,
        allow_recon_loop=payload.allow_recon_loop,
        recon_approval_policy=payload.recon_approval_policy,
        exploitation_requires_validation=payload.exploitation_requires_validation,
        lab_allow_llm_poc=payload.lab_allow_llm_poc,
        llm_budget=(payload.llm_budget.model_dump() if payload.llm_budget is not None else None),
    )
    plan_id: str | None = None
    if payload.start:
        try:
            with assessments_service.use_assessment(session, assessment.id) as current:
                plan = create_assessment_plan(
                    session,
                    settings=settings,
                    project_id=project_id,
                    actor_id=actor_id,
                    objective=current.objective,
                    max_tasks=current.max_tasks,
                    allow_recon_loop=current.allow_recon_loop,
                    background=payload.background,
                    scheduled_for=payload.scheduled_for,
                    orchestration_mode=current.orchestration_mode,
                    provider=provider,
                )
                plan_id = plan.id
        except Exception:
            session.rollback()
            fresh = session.get(Assessment, assessment.id)
            if fresh is not None:
                session.delete(fresh)
                session.commit()
            raise
        assessment = assessments_service.get_assessment(session, assessment.id)
    data = assessments_service.assessment_snapshot(assessment)
    data["plan_id"] = plan_id
    return AssessmentResponse.model_validate(data)


@router.get(
    "/assessments/{assessment_id}",
    response_model=AssessmentResponse,
)
def get_assessment_endpoint(
    assessment_id: str,
    session: Session = Depends(get_session),
) -> AssessmentResponse:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return AssessmentResponse.model_validate(assessments_service.assessment_snapshot(assessment))


@router.post(
    "/assessments/{assessment_id}/cancel",
    response_model=AssessmentResponse,
)
def cancel_assessment_endpoint(
    assessment_id: str,
    payload: AssessmentCancelRequest | None = None,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> AssessmentResponse:
    assessment = assessments_service.get_assessment(session, assessment_id)
    from sqlalchemy import select

    plans = list(
        session.scalars(select(AssessmentPlan).where(AssessmentPlan.assessment_id == assessment_id))
    )
    for plan in plans:
        if plan.status not in ("completed", "failed", "blocked", "cancelled"):
            plans_service.cancel_plan(session, plan_id=plan.id, actor_id=actor_id)
    assessment = assessments_service.get_assessment(session, assessment_id)
    assessments_service.update_assessment_status(
        session,
        assessment,
        "cancelled",
        actor_id=actor_id,
        error=payload.reason if payload is not None else None,
    )
    session.commit()
    assessment = assessments_service.get_assessment(session, assessment_id)
    return AssessmentResponse.model_validate(assessments_service.assessment_snapshot(assessment))


@router.post(
    "/assessments/{assessment_id}/archive",
    response_model=AssessmentResponse,
)
def archive_assessment_endpoint(
    assessment_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> AssessmentResponse:
    assessment = assessments_service.get_assessment(session, assessment_id)
    assessments_service.update_assessment_status(session, assessment, "archived", actor_id=actor_id)
    session.commit()
    assessment = assessments_service.get_assessment(session, assessment_id)
    return AssessmentResponse.model_validate(assessments_service.assessment_snapshot(assessment))


@router.patch("/projects/{project_id}", response_model=ProjectResponse)
def update_project(
    project_id: str,
    payload: ProjectUpdate,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> AssessmentProject:
    return project_service.update_project(
        session,
        actor_id=actor_id,
        project_id=project_id,
        changes=payload.model_dump(exclude_unset=True),
    )


@router.post(
    "/projects/{project_id}/clone",
    response_model=ProjectResponse,
    status_code=status.HTTP_201_CREATED,
)
def clone_project_endpoint(
    project_id: str,
    payload: ProjectCloneRequest | None = None,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> AssessmentProject:
    return project_service.clone_project(
        session,
        actor_id=actor_id,
        project_id=project_id,
        name=payload.name if payload is not None else None,
    )


@router.delete("/projects/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(
    project_id: str,
    confirm: bool = Query(default=False),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> None:
    project_service.delete_project(
        session, actor_id=actor_id, project_id=project_id, confirm=confirm
    )


@router.put("/projects/{project_id}/authorization", response_model=ProjectResponse)
def upsert_authorization(
    project_id: str,
    payload: AuthorizationUpsert,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> AssessmentProject:
    return project_service.set_authorization(
        session,
        actor_id=actor_id,
        project_id=project_id,
        authorizer=payload.authorizer,
        approval_reference=payload.approval_reference,
        authorized_targets=payload.authorized_targets,
        confirm=payload.confirm,
        exploitation_mode=payload.exploitation_mode,
        exploitation_mode_confirm=payload.exploitation_mode_confirm,
    )


@router.post(
    "/projects/{project_id}/authorization/document",
    response_model=AuthorizationResponse,
)
async def upload_authorization_document(
    project_id: str,
    document: UploadFile = File(...),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> AuthorizationResponse:
    content = await document.read()
    project = project_service.upload_authorization_document(
        session,
        actor_id=actor_id,
        project_id=project_id,
        data_dir=settings.app.data_dir,
        filename=document.filename or "authorization",
        content=content,
    )
    if project.authorization is None:
        raise RuntimeError("Authorization record missing after upload")
    return AuthorizationResponse.model_validate(project.authorization)


@router.post(
    "/projects/{project_id}/scope-rules",
    response_model=ScopeRuleResponse,
    status_code=status.HTTP_201_CREATED,
)
def add_scope_rule(
    project_id: str,
    payload: ScopeRuleCreate,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> ScopeRule:
    return project_service.add_scope_rule(
        session,
        actor_id=actor_id,
        project_id=project_id,
        action=payload.action,
        target_type=payload.target_type,
        target_value=payload.target_value,
        ports=payload.ports,
        protocols=payload.protocols,
        methods=payload.methods,
        max_rate_per_second=payload.max_rate_per_second,
        max_concurrency=payload.max_concurrency,
        confirm=payload.confirm,
    )


def _release_runner_for_project(settings: Any, session: Session, project_id: str) -> None:
    import os as _os

    import httpx as _httpx

    from broski.domain import assessments as _assessments

    assessment = _assessments.latest_assessment(session, project_id)
    manager_url = (settings.tool_runner.manager_url or "").rstrip("/")
    if assessment is None or not manager_url:
        return
    token = _os.environ.get(settings.tool_runner.manager_token_env or "") or ""
    with __import__("contextlib").suppress(Exception):
        _httpx.delete(
            f"{manager_url}/sessions/{assessment.id}",
            headers={"X-Runner-Manager-Token": token},
            timeout=5.0,
        )


@router.put(
    "/projects/{project_id}/scope-rules/{rule_id}",
    response_model=ScopeRuleResponse,
)
def update_scope_rule(
    project_id: str,
    rule_id: str,
    payload: ScopeRuleCreate,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> ScopeRule:
    rule = project_service.update_scope_rule(
        session,
        actor_id=actor_id,
        project_id=project_id,
        rule_id=rule_id,
        action=payload.action,
        target_type=payload.target_type,
        target_value=payload.target_value,
        ports=payload.ports,
        protocols=payload.protocols,
        methods=payload.methods,
        max_rate_per_second=payload.max_rate_per_second,
        max_concurrency=payload.max_concurrency,
        confirm=payload.confirm,
    )
    _release_runner_for_project(settings, session, project_id)
    return rule


@router.delete(
    "/projects/{project_id}/scope-rules/{rule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_scope_rule(
    project_id: str,
    rule_id: str,
    confirm: bool = Query(default=False),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> None:
    project_service.delete_scope_rule(
        session,
        actor_id=actor_id,
        project_id=project_id,
        rule_id=rule_id,
        confirm=confirm,
    )
    _release_runner_for_project(settings, session, project_id)


@router.post(
    "/projects/{project_id}/policy/evaluate",
    response_model=PolicyDecision,
)
def evaluate_policy(
    project_id: str,
    payload: PolicyEvaluateRequest,
    session: Session = Depends(get_session),
) -> PolicyDecision:
    project = project_service.get_project(session, project_id)
    engine = PolicyEngine()
    return engine.evaluate_target(
        project,
        target=payload.target,
        method=payload.method,
        port=payload.port,
        protocol=payload.protocol,
    )


@router.get("/projects/{project_id}/members", response_model=list[ProjectMemberResponse])
def list_project_members_endpoint(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[ProjectMemberResponse]:
    project_service.get_project(session, project_id)
    return [
        ProjectMemberResponse.model_validate(member)
        for member in acl.list_project_members(session, project_id)
    ]


@router.post(
    "/projects/{project_id}/members",
    response_model=ProjectMemberResponse,
    status_code=status.HTTP_201_CREATED,
)
def add_project_member_endpoint(
    project_id: str,
    payload: ProjectMemberCreateRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> ProjectMemberResponse:
    project_service.get_project(session, project_id)
    member = acl.add_project_member(
        session,
        actor_id=actor_id,
        project_id=project_id,
        role=payload.role,
        user_id=payload.user_id,
        username=payload.username,
    )
    return ProjectMemberResponse.model_validate(member)


@router.patch(
    "/projects/{project_id}/members/{member_id}",
    response_model=ProjectMemberResponse,
)
def update_project_member_endpoint(
    project_id: str,
    member_id: str,
    payload: ProjectMemberUpdateRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> ProjectMemberResponse:
    project_service.get_project(session, project_id)
    member = acl.update_project_member(
        session,
        actor_id=actor_id,
        project_id=project_id,
        member_id=member_id,
        role=payload.role,
    )
    return ProjectMemberResponse.model_validate(member)


@router.delete(
    "/projects/{project_id}/members/{member_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def remove_project_member_endpoint(
    project_id: str,
    member_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> None:
    project_service.get_project(session, project_id)
    acl.remove_project_member(
        session,
        actor_id=actor_id,
        project_id=project_id,
        member_id=member_id,
    )


@router.get("/projects/{project_id}/audit", response_model=list[AuditEventResponse])
def get_project_audit(
    project_id: str,
    limit: int = Query(default=200, ge=1, le=1000),
    campaign_id: str | None = Query(default=None),
    session: Session = Depends(get_session),
) -> list[AuditEvent]:
    project_service.get_project(session, project_id)
    if campaign_id is not None:
        _load_campaign_for_project(session, project_id=project_id, campaign_id=campaign_id)
        return campaign_audit_events(session, campaign_id, limit=limit)
    return list_audit_events(session, project_id=project_id, limit=limit)


@router.get("/audit", response_model=list[AuditEventResponse])
def get_audit(
    request: Request,
    project_id: str | None = Query(default=None),
    campaign_id: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    session: Session = Depends(get_session),
) -> list[AuditEvent]:
    auth = getattr(request.state, "auth", None)
    allowed = acl.accessible_project_ids(session, auth)
    if campaign_id is not None:
        campaign = agent_campaigns_service.get_campaign(session, campaign_id)
        if project_id is not None and campaign.project_id != project_id:
            raise NotFoundError(
                f"Agent campaign '{campaign_id}' not found in project '{project_id}'",
                code="agent_campaign_not_found",
            )
        if allowed is not None and campaign.project_id not in allowed:
            raise BroskiError(
                "No access to this project",
                code="project_forbidden",
                status_code=403,
            )
        return campaign_audit_events(session, campaign_id, limit=limit)
    if allowed is not None:
        if project_id is not None and project_id not in allowed:
            raise BroskiError(
                "No access to this project",
                code="project_forbidden",
                status_code=403,
            )
        events = list_audit_events(session, project_id=project_id, limit=limit)
        if project_id is not None:
            return events
        return [event for event in events if event.project_id in allowed]
    return list_audit_events(session, project_id=project_id, limit=limit)


@router.post(
    "/projects/{project_id}/jobs",
    response_model=JobResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def submit_job(
    project_id: str,
    payload: ToolJobRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> Job:
    return gateway.submit_tool_job(
        session,
        settings=settings,
        actor_id=actor_id,
        project_id=project_id,
        method=payload.method,
        target=payload.target,
        port=payload.port,
        protocol=payload.protocol,
        parameters=payload.parameters,
    )


@router.get("/projects/{project_id}/jobs", response_model=list[JobResponse])
def list_project_jobs(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[Job]:
    project_service.get_project(session, project_id)
    return job_service.list_jobs(session, project_id=project_id)


@router.get("/jobs/{job_id}", response_model=JobResponse)
def get_job(
    job_id: str,
    session: Session = Depends(get_session),
) -> Job:
    return job_service.get_job(session, job_id)


@router.get("/approvals", response_model=list[ApprovalResponse])
def list_approvals(
    request: Request,
    project_id: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    session: Session = Depends(get_session),
) -> list[ApprovalRequest]:
    auth = getattr(request.state, "auth", None)
    allowed = acl.accessible_project_ids(session, auth)
    if allowed is not None:
        if project_id is not None and project_id not in allowed:
            raise BroskiError(
                "No access to this project",
                code="project_forbidden",
                status_code=403,
            )
        approvals = job_service.list_approvals(session, project_id=project_id, status=status_filter)
        if project_id is not None:
            return approvals
        return [approval for approval in approvals if approval.project_id in allowed]
    return job_service.list_approvals(session, project_id=project_id, status=status_filter)


@router.post("/approvals/{approval_id}/approve", response_model=ApprovalResponse)
def approve_approval(
    approval_id: str,
    payload: ApprovalDecision | None = None,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> ApprovalRequest:
    return job_service.decide_approval(
        session,
        actor_id=actor_id,
        approval_id=approval_id,
        approve=True,
        reason=payload.reason if payload is not None else None,
    )


@router.post("/approvals/{approval_id}/deny", response_model=ApprovalResponse)
def deny_approval(
    approval_id: str,
    payload: ApprovalDecision | None = None,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> ApprovalRequest:
    return job_service.decide_approval(
        session,
        actor_id=actor_id,
        approval_id=approval_id,
        approve=False,
        reason=payload.reason if payload is not None else None,
    )


@router.get("/projects/{project_id}/assets", response_model=list[AssetResponse])
def get_project_assets(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[Asset]:
    project_service.get_project(session, project_id)
    return inventory_service.list_assets(session, project_id=project_id)


@router.get("/projects/{project_id}/services", response_model=list[ServiceResponse])
def get_project_services(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[Service]:
    project_service.get_project(session, project_id)
    return inventory_service.list_services(session, project_id=project_id)


@router.get("/projects/{project_id}/evidence", response_model=list[EvidenceResponse])
def get_project_evidence(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[Evidence]:
    project_service.get_project(session, project_id)
    return evidence_service.list_evidence(session, project_id=project_id)


@router.post("/projects/{project_id}/ingest", response_model=IngestResponse)
async def ingest_report(
    project_id: str,
    file: UploadFile = File(...),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> IngestResponse:
    content = await file.read()
    summary = ingestion_service.ingest_report(
        session,
        data_dir=settings.app.data_dir,
        actor_id=actor_id,
        project_id=project_id,
        filename=file.filename or "report",
        content=content,
    )
    analysis = run_project_analysis(
        session,
        settings=settings,
        project_id=project_id,
        actor_id=actor_id,
        provider=provider,
    )
    return IngestResponse(
        evidence_id=summary.evidence_id,
        report_format=summary.report_format,
        records_total=summary.records_total,
        findings_created=summary.findings_created,
        findings_deduplicated=summary.findings_deduplicated,
        finding_ids=summary.finding_ids,
        analysis=AnalysisSummaryResponse.model_validate(analysis.model_dump()),
    )


@router.post("/projects/{project_id}/analyze", response_model=AnalysisSummaryResponse)
def analyze_project(
    project_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> AnalysisSummary:
    return run_project_analysis(
        session,
        settings=settings,
        project_id=project_id,
        actor_id=actor_id,
        provider=provider,
    )


@router.get("/projects/{project_id}/findings", response_model=list[FindingResponse])
def get_project_findings(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[Finding]:
    project_service.get_project(session, project_id)
    return findings_service.list_findings(session, project_id=project_id)


@router.get("/findings/{finding_id}", response_model=FindingResponse)
def get_finding(
    finding_id: str,
    session: Session = Depends(get_session),
) -> Finding:
    return findings_service.get_finding(session, finding_id)


@router.post("/findings/{finding_id}/validation", response_model=FindingResponse)
def validate_finding(
    finding_id: str,
    payload: FindingValidationUpdate,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Finding:
    return findings_service.update_finding_validation(
        session,
        actor_id=actor_id,
        finding_id=finding_id,
        validation_status=payload.validation_status,
        note=payload.note,
    )


@router.post("/evidence/{evidence_id}/validation", response_model=EvidenceResponse)
def validate_evidence(
    evidence_id: str,
    payload: EvidenceValidationUpdate,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Evidence:
    return findings_service.update_evidence_validation(
        session,
        actor_id=actor_id,
        evidence_id=evidence_id,
        validation_status=payload.validation_status,
        note=payload.note,
    )


@router.get(
    "/projects/{project_id}/risk-assessments",
    response_model=list[RiskAssessmentResponse],
)
def get_project_risk_assessments(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[RiskAssessment]:
    project_service.get_project(session, project_id)
    return findings_service.list_risk_assessments(session, project_id=project_id)


@router.get("/projects/{project_id}/agent-runs", response_model=list[AgentRunResponse])
def get_project_agent_runs(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[AgentRun]:
    project_service.get_project(session, project_id)
    return findings_service.list_agent_runs(session, project_id=project_id)


@router.post(
    "/projects/{project_id}/exploitation/requests",
    response_model=ExploitationRequestResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_exploitation_request_endpoint(
    project_id: str,
    payload: ExploitationRequestCreate,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> Any:
    return exploitation_service.create_exploitation_request(
        session,
        settings=settings,
        actor_id=actor_id,
        project_id=project_id,
        validation_record_id=payload.validation_record_id,
        title=payload.title,
        action=payload.action,
        target=payload.target,
        port=payload.port,
        protocol=payload.protocol,
        parameters=payload.parameters,
        rationale=payload.rationale,
        expected_evidence=payload.expected_evidence,
        rollback_plan=payload.rollback_plan,
        stop_conditions=payload.stop_conditions,
        approval_ttl_minutes=payload.approval_ttl_minutes,
    )


@router.get(
    "/projects/{project_id}/exploitation/requests",
    response_model=list[ExploitationRequestResponse],
)
def list_project_exploitation_requests(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[Any]:
    project_service.get_project(session, project_id)
    return exploitation_service.list_exploitation_requests(session, project_id=project_id)


@router.get(
    "/exploitation/requests/{request_id}",
    response_model=ExploitationRequestResponse,
)
def get_exploitation_request_endpoint(
    request_id: str,
    session: Session = Depends(get_session),
) -> Any:
    return exploitation_service.get_exploitation_request(session, request_id)


@router.post(
    "/exploitation/requests/{request_id}/approve",
    response_model=ExploitationRequestResponse,
)
def approve_exploitation_request_endpoint(
    request_id: str,
    payload: ExploitationDecisionRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> Any:
    return exploitation_service.decide_exploitation_request(
        session,
        settings=settings,
        actor_id=actor_id,
        request_id=request_id,
        approve=True,
        confirm=payload.confirm,
        reason=payload.reason,
    )


@router.post(
    "/exploitation/requests/{request_id}/deny",
    response_model=ExploitationRequestResponse,
)
def deny_exploitation_request_endpoint(
    request_id: str,
    payload: ExploitationDecisionRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> Any:
    return exploitation_service.decide_exploitation_request(
        session,
        settings=settings,
        actor_id=actor_id,
        request_id=request_id,
        approve=False,
        confirm=payload.confirm,
        reason=payload.reason,
    )


@router.post(
    "/exploitation/requests/{request_id}/execute",
    response_model=ExploitationRequestResponse,
)
def execute_exploitation_request_endpoint(
    request_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> Any:
    return exploitation_service.execute_exploitation_request(
        session,
        settings=settings,
        actor_id=actor_id,
        request_id=request_id,
    )


@router.get("/exploitation/catalog")
def get_exploitation_catalog() -> list[dict[str, Any]]:
    return catalog_snapshot()


@router.put(
    "/projects/{project_id}/exploitation/mode",
    response_model=ProjectResponse,
)
def set_exploitation_mode_endpoint(
    project_id: str,
    payload: ExploitationModeUpdate,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Any:
    return project_service.set_exploitation_mode(
        session,
        actor_id=actor_id,
        project_id=project_id,
        mode=payload.mode,
        confirm=payload.confirm,
        reason=payload.reason,
    )


@router.post("/projects/{project_id}/exploitation/run")
def run_exploitation_endpoint(
    project_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return exploitation_service.run_exploitation_sweep(
        session,
        settings=settings,
        project_id=project_id,
        actor_id=actor_id,
    )


@router.post(
    "/exploitation/requests/{request_id}/outcome",
    response_model=ExploitationRequestResponse,
)
def record_exploitation_outcome_endpoint(
    request_id: str,
    payload: ExploitationOutcomeRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Any:
    return exploitation_service.record_exploitation_outcome(
        session,
        actor_id=actor_id,
        request_id=request_id,
        outcome=payload.outcome,
        notes=payload.notes,
    )


@router.post(
    "/projects/{project_id}/validation/run",
    response_model=ValidationSuiteResponse,
    status_code=status.HTTP_200_OK,
)
def run_validation_endpoint(
    project_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> ValidationSuiteResponse:
    suite = run_validation_analysis_suite(
        session,
        settings=settings,
        project_id=project_id,
        actor_id=actor_id,
        provider=provider,
    )
    return ValidationSuiteResponse.model_validate(suite.model_dump())


@router.get("/projects/{project_id}/validation")
def get_validation_overview(
    project_id: str,
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    project = project_service.get_project(session, project_id)
    return validation_service.validation_snapshot(session, project)


@router.get(
    "/projects/{project_id}/validation/records",
    response_model=list[ValidationRecordResponse],
)
def list_project_validation_records(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[Any]:
    project_service.get_project(session, project_id)
    return validation_service.list_validation_records(session, project_id=project_id)


@router.get("/validation/{record_id}", response_model=ValidationRecordResponse)
def get_validation_record_endpoint(
    record_id: str,
    session: Session = Depends(get_session),
) -> Any:
    return validation_service.get_validation_record(session, record_id)


@router.post(
    "/projects/{project_id}/research/run",
    response_model=ResearchSuiteResponse,
    status_code=status.HTTP_200_OK,
)
def run_research_endpoint(
    project_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> ResearchSuiteResponse:
    assessment = assessments_service.latest_assessment(session, project_id)
    runtime_provider: LLMProvider = provider
    ledger = None
    if assessment is not None:
        ledger = ledger_for_assessment(assessment, settings)
        runtime_provider = AssessmentBudgetProvider(provider, ledger, phase="research")
    suite = run_research_analysis_suite(
        session,
        settings=settings,
        project_id=project_id,
        actor_id=actor_id,
        provider=runtime_provider,
    )
    if assessment is not None and ledger is not None:
        save_assessment_budget_usage(assessment, ledger)
        session.commit()
    return ResearchSuiteResponse.model_validate(suite.model_dump())


@router.get("/projects/{project_id}/research")
def get_research_overview(
    project_id: str,
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    project = project_service.get_project(session, project_id)
    return research_service.research_snapshot(session, project)


@router.get(
    "/projects/{project_id}/research/items",
    response_model=list[ResearchItemResponse],
)
def list_project_research_items(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[Any]:
    project_service.get_project(session, project_id)
    return research_service.list_research_items(session, project_id=project_id)


@router.get("/research/{research_item_id}", response_model=ResearchItemResponse)
def get_research_item_endpoint(
    research_item_id: str,
    session: Session = Depends(get_session),
) -> Any:
    return research_service.get_research_item(session, research_item_id)


@router.post(
    "/projects/{project_id}/recon/run",
    response_model=PlanResponse,
    status_code=status.HTTP_201_CREATED,
)
def run_autonomous_recon_endpoint(
    project_id: str,
    payload: AutonomousReconRequest | None = None,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> AssessmentPlan:
    request_data = payload or AutonomousReconRequest()
    objective = request_data.objective or (
        "Perform autonomous reconnaissance using passive recon agents and bounded active "
        "discovery, then correlate gaps and draft a report."
    )
    with assessments_service.use_runnable_assessment(session, project_id, actor_id=actor_id):
        return create_assessment_plan(
            session,
            settings=settings,
            project_id=project_id,
            actor_id=actor_id,
            objective=objective,
            max_tasks=request_data.max_tasks,
            allow_recon_loop=request_data.allow_recon_loop,
            background=request_data.background,
            scheduled_for=request_data.scheduled_for,
            orchestration_mode="autonomous",
            provider=provider,
        )


@router.post("/projects/{project_id}/recon/analyze", response_model=ReconSuiteResponse)
def analyze_recon_endpoint(
    project_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> Any:
    return run_recon_analysis_suite(
        session,
        settings=settings,
        project_id=project_id,
        actor_id=actor_id,
        provider=provider,
    )


@router.get(
    "/projects/{project_id}/recon/endpoints",
    response_model=list[ReconEndpointResponse],
)
def list_recon_endpoints_endpoint(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[ReconEndpointResponse]:
    project_service.get_project(session, project_id)
    return [
        ReconEndpointResponse.model_validate(item)
        for item in recon_service.list_endpoints(session, project_id=project_id)
    ]


@router.get(
    "/projects/{project_id}/recon/leads",
    response_model=list[ReconLeadResponse],
)
def list_recon_leads_endpoint(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[ReconLeadResponse]:
    project_service.get_project(session, project_id)
    return [
        ReconLeadResponse.model_validate(item)
        for item in recon_service.list_leads(session, project_id=project_id)
    ]


@router.get(
    "/projects/{project_id}/recon/coverage",
    response_model=list[ReconCoverageResponse],
)
def list_recon_coverage_endpoint(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[ReconCoverageResponse]:
    project_service.get_project(session, project_id)
    return [
        ReconCoverageResponse.model_validate(item)
        for item in recon_service.list_coverage(session, project_id=project_id)
    ]


@router.get("/projects/{project_id}/recon")
def get_recon_overview(
    project_id: str,
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    project = project_service.get_project(session, project_id)
    return {
        "snapshot": recon_service.recon_snapshot(session, project),
        "correlation": recon_service.correlate_recon(session, project),
        "endpoints": [
            ReconEndpointResponse.model_validate(item).model_dump()
            for item in recon_service.list_endpoints(session, project_id=project_id)
        ],
        "coverage": [
            ReconCoverageResponse.model_validate(item).model_dump()
            for item in recon_service.list_coverage(session, project_id=project_id)
        ],
        "leads": [
            ReconLeadResponse.model_validate(item).model_dump()
            for item in recon_service.list_leads(session, project_id=project_id)
        ],
    }


@router.post("/projects/{project_id}/loops/recon", response_model=LoopSummary)
def run_recon_loop_endpoint(
    project_id: str,
    payload: ReconLoopRequest | None = None,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> LoopSummary:
    max_iterations = payload.max_iterations if payload is not None else 3
    background = payload.background if payload is not None else False
    return run_recon_loop(
        session,
        settings=settings,
        project_id=project_id,
        actor_id=actor_id,
        provider=provider,
        max_iterations=max_iterations,
        background=background,
    )


@router.get("/projects/{project_id}/loops", response_model=list[LoopRunResponse])
def list_project_loops(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[LoopRun]:
    project_service.get_project(session, project_id)
    return loops_service.list_loop_runs(session, project_id=project_id)


@router.get("/loops/{loop_run_id}", response_model=LoopRunResponse)
def get_loop_run(
    loop_run_id: str,
    session: Session = Depends(get_session),
) -> LoopRun:
    return loops_service.get_loop_run(session, loop_run_id)


@router.post("/loops/{loop_run_id}/resume", response_model=LoopSummary)
def resume_loop_endpoint(
    loop_run_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> LoopSummary:
    return resume_recon_loop(
        session,
        settings=settings,
        loop_run_id=loop_run_id,
        actor_id=actor_id,
        provider=provider,
    )


@router.post("/loops/{loop_run_id}/cancel", response_model=LoopRunResponse)
def cancel_loop_endpoint(
    loop_run_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> LoopRun:
    return loops_service.cancel_loop_run(session, loop_run_id=loop_run_id, actor_id=actor_id)


@router.post(
    "/projects/{project_id}/reports",
    response_model=ReportResponse,
    status_code=status.HTTP_201_CREATED,
)
def generate_report(
    project_id: str,
    payload: ReportCreateRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Report:
    return reports_service.generate_report(
        session,
        actor_id=actor_id,
        project_id=project_id,
        report_type=payload.report_type,
    )


@router.get("/projects/{project_id}/reports", response_model=list[ReportResponse])
def list_project_reports(
    project_id: str,
    session: Session = Depends(get_session),
) -> list[Report]:
    project_service.get_project(session, project_id)
    return reports_service.list_reports(session, project_id=project_id)


@router.get("/reports/{report_id}", response_model=ReportResponse)
def get_report(report_id: str, session: Session = Depends(get_session)) -> Report:
    return reports_service.get_report(session, report_id)


@router.post("/reports/{report_id}/approve", response_model=ReportResponse)
def approve_report(
    report_id: str,
    payload: ReportApproveRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Report:
    return reports_service.approve_report(
        session,
        actor_id=actor_id,
        report_id=report_id,
        confirm=payload.confirm,
        note=payload.note,
    )


@router.post("/reports/{report_id}/publish", response_model=ReportResponse)
def publish_report(
    report_id: str,
    payload: ReportPublishRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Report:
    return reports_service.publish_report(
        session,
        actor_id=actor_id,
        report_id=report_id,
        confirm=payload.confirm,
        acknowledge_unverified=payload.acknowledge_unverified,
    )


@router.get("/reports/{report_id}/export")
def export_report(
    report_id: str,
    format: str = Query(default="markdown", pattern="^(markdown|html|pdf)$"),
    session: Session = Depends(get_session),
) -> Response:
    report = reports_service.get_report(session, report_id)
    if format == "html":
        return HTMLResponse(content=reports_service.markdown_to_html(report.markdown_content))
    if format == "pdf":
        return Response(
            content=markdown_to_pdf(report.markdown_content),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="report-{report.id}.pdf"'},
        )
    return Response(
        content=report.markdown_content,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="report-{report.id}.md"'},
    )


@router.get("/assessments/{assessment_id}/summary", response_model=ProjectSummaryResponse)
def assessment_summary(
    assessment_id: str, session: Session = Depends(get_session)
) -> dict[str, Any]:
    assessment = assessments_service.get_assessment(session, assessment_id)
    summary = summary_service.build_project_summary(session, assessment.project_id)
    summary["assessment_id"] = assessment_id
    return summary


@router.get(
    "/assessments/{assessment_id}/findings",
    response_model=list[FindingResponse],
)
def assessment_findings(
    assessment_id: str, session: Session = Depends(get_session)
) -> list[Finding]:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return findings_service.list_findings(session, project_id=assessment.project_id)


@router.get(
    "/assessments/{assessment_id}/evidence",
    response_model=list[EvidenceResponse],
)
def assessment_evidence(
    assessment_id: str, session: Session = Depends(get_session)
) -> list[Evidence]:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return evidence_service.list_evidence(session, project_id=assessment.project_id)


@router.get("/assessments/{assessment_id}/jobs", response_model=list[JobResponse])
def assessment_jobs(assessment_id: str, session: Session = Depends(get_session)) -> list[Job]:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return job_service.list_jobs(session, project_id=assessment.project_id)


@router.get("/assessments/{assessment_id}/assets", response_model=list[AssetResponse])
def assessment_assets(assessment_id: str, session: Session = Depends(get_session)) -> list[Asset]:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return inventory_service.list_assets(session, project_id=assessment.project_id)


@router.get(
    "/assessments/{assessment_id}/services",
    response_model=list[ServiceResponse],
)
def assessment_services(
    assessment_id: str, session: Session = Depends(get_session)
) -> list[Service]:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return inventory_service.list_services(session, project_id=assessment.project_id)


@router.get(
    "/assessments/{assessment_id}/reports",
    response_model=list[ReportResponse],
)
def assessment_reports(assessment_id: str, session: Session = Depends(get_session)) -> list[Report]:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return reports_service.list_reports(session, project_id=assessment.project_id)


@router.get("/assessments/{assessment_id}/plans", response_model=list[PlanResponse])
def assessment_plans(
    assessment_id: str, session: Session = Depends(get_session)
) -> list[AssessmentPlan]:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return plans_service.list_plans(session, project_id=assessment.project_id)


@router.get(
    "/assessments/{assessment_id}/loops",
    response_model=list[LoopRunResponse],
)
def assessment_loops(assessment_id: str, session: Session = Depends(get_session)) -> list[LoopRun]:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return loops_service.list_loop_runs(session, project_id=assessment.project_id)


@router.get(
    "/assessments/{assessment_id}/research-items",
    response_model=list[ResearchItemResponse],
)
def assessment_research_items(
    assessment_id: str, session: Session = Depends(get_session)
) -> list[Any]:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return research_service.list_research_items(session, project_id=assessment.project_id)


@router.get(
    "/assessments/{assessment_id}/validation-records",
    response_model=list[ValidationRecordResponse],
)
def assessment_validation_records(
    assessment_id: str, session: Session = Depends(get_session)
) -> list[Any]:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return validation_service.list_validation_records(session, project_id=assessment.project_id)


@router.get(
    "/assessments/{assessment_id}/exploitation-requests",
    response_model=list[ExploitationRequestResponse],
)
def assessment_exploitation_requests(
    assessment_id: str, session: Session = Depends(get_session)
) -> list[Any]:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return exploitation_service.list_exploitation_requests(
        session, project_id=assessment.project_id
    )


@router.get(
    "/assessments/{assessment_id}/approvals",
    response_model=list[ApprovalResponse],
)
def assessment_approvals(
    assessment_id: str, session: Session = Depends(get_session)
) -> list[ApprovalRequest]:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return job_service.list_approvals(session, project_id=assessment.project_id)


@router.get(
    "/assessments/{assessment_id}/recon-endpoints",
    response_model=list[ReconEndpointResponse],
)
def assessment_recon_endpoints(
    assessment_id: str, session: Session = Depends(get_session)
) -> list[ReconEndpointResponse]:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return [
        ReconEndpointResponse.model_validate(item)
        for item in recon_service.list_endpoints(session, project_id=assessment.project_id)
    ]


@router.get(
    "/assessments/{assessment_id}/recon-leads",
    response_model=list[ReconLeadResponse],
)
def assessment_recon_leads(
    assessment_id: str, session: Session = Depends(get_session)
) -> list[ReconLeadResponse]:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return [
        ReconLeadResponse.model_validate(item)
        for item in recon_service.list_leads(session, project_id=assessment.project_id)
    ]


@router.get(
    "/assessments/{assessment_id}/recon-coverage",
    response_model=list[ReconCoverageResponse],
)
def assessment_recon_coverage(
    assessment_id: str, session: Session = Depends(get_session)
) -> list[ReconCoverageResponse]:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return [
        ReconCoverageResponse.model_validate(item)
        for item in recon_service.list_coverage(session, project_id=assessment.project_id)
    ]


@router.get(
    "/assessments/{assessment_id}/audit",
    response_model=list[AuditEventResponse],
)
def assessment_audit(
    assessment_id: str,
    session: Session = Depends(get_session),
    limit: int = Query(default=200, ge=1, le=1000),
) -> list[AuditEvent]:
    assessments_service.get_assessment(session, assessment_id)
    return list_audit_events(session, assessment_id=assessment_id, limit=limit)


@router.post(
    "/assessments/{assessment_id}/plans",
    response_model=PlanResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_assessment_plan_for_assessment(
    assessment_id: str,
    payload: PlanCreateRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> AssessmentPlan:
    assessment = assessments_service.get_assessment(session, assessment_id)
    with assessments_service.use_assessment(session, assessment.id):
        return create_assessment_plan(
            session,
            settings=settings,
            project_id=assessment.project_id,
            actor_id=actor_id,
            objective=payload.objective,
            max_tasks=payload.max_tasks,
            allow_recon_loop=payload.allow_recon_loop,
            background=payload.background,
            scheduled_for=payload.scheduled_for,
            orchestration_mode=payload.orchestration_mode,
            provider=provider,
        )


@router.post(
    "/assessments/{assessment_id}/jobs",
    response_model=JobResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def submit_assessment_job(
    assessment_id: str,
    payload: ToolJobRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> Job:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return gateway.submit_tool_job(
        session,
        settings=settings,
        actor_id=actor_id,
        project_id=assessment.project_id,
        method=payload.method,
        target=payload.target,
        port=payload.port,
        protocol=payload.protocol,
        parameters=payload.parameters,
    )


@router.post(
    "/assessments/{assessment_id}/research/run",
    response_model=ResearchSuiteResponse,
)
def run_assessment_research(
    assessment_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> ResearchSuiteResponse:
    assessment = assessments_service.get_assessment(session, assessment_id)
    ledger = ledger_for_assessment(assessment, settings)
    suite = run_research_analysis_suite(
        session,
        settings=settings,
        project_id=assessment.project_id,
        actor_id=actor_id,
        provider=AssessmentBudgetProvider(provider, ledger, phase="research"),
    )
    save_assessment_budget_usage(assessment, ledger)
    session.commit()
    return ResearchSuiteResponse.model_validate(suite.model_dump())


@router.post(
    "/assessments/{assessment_id}/validation/run",
    response_model=ValidationSuiteResponse,
)
def run_assessment_validation(
    assessment_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> ValidationSuiteResponse:
    assessment = assessments_service.get_assessment(session, assessment_id)
    suite = run_validation_analysis_suite(
        session,
        settings=settings,
        project_id=assessment.project_id,
        actor_id=actor_id,
        provider=provider,
    )
    return ValidationSuiteResponse.model_validate(suite.model_dump())


@router.post("/assessments/{assessment_id}/exploitation/run")
def run_assessment_exploitation(
    assessment_id: str,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return exploitation_service.run_exploitation_sweep(
        session,
        settings=settings,
        project_id=assessment.project_id,
        actor_id=actor_id,
    )


@router.post(
    "/assessments/{assessment_id}/reports",
    response_model=ReportResponse,
    status_code=status.HTTP_201_CREATED,
)
def generate_assessment_report(
    assessment_id: str,
    payload: ReportCreateRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Report:
    assessment = assessments_service.get_assessment(session, assessment_id)
    return reports_service.generate_report(
        session,
        actor_id=actor_id,
        project_id=assessment.project_id,
        report_type=payload.report_type,
    )


@router.get("/exploit-artifacts")
def list_exploit_artifacts_endpoint(
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings),
) -> list[dict[str, Any]]:
    return [
        review.snapshot()
        for review in exploit_review_service.list_artifact_reviews(
            data_dir=settings.app.data_dir, settings=settings.exploit_review
        )
    ]


@router.get("/exploit-artifacts/{sha256}")
def get_exploit_artifact_endpoint(
    sha256: str,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    review = exploit_review_service.load_artifact_review(
        sha256, data_dir=settings.app.data_dir, settings=settings.exploit_review
    )
    result = review.snapshot()
    result["preview"] = exploit_review_service.artifact_preview(review)
    return result


@router.post("/exploit-artifacts/quarantine", status_code=status.HTTP_201_CREATED)
def quarantine_exploit_artifact_endpoint(
    payload: ExploitArtifactQuarantineRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    review = exploit_review_service.fetch_and_quarantine_url(
        payload.url,
        data_dir=settings.app.data_dir,
        filename=payload.filename,
        cve_id=payload.cve_id,
        note=payload.note,
        settings=settings.exploit_review,
    )
    record_audit_event(
        session,
        actor_id=actor_id,
        action="exploit_artifact.quarantined",
        entity_type="exploit_artifact",
        entity_id=review.sha256,
        project_id=payload.project_id,
        details=review.snapshot(),
    )
    session.commit()
    return review.snapshot()


@router.post("/exploit-artifacts/adapt", status_code=status.HTTP_201_CREATED)
def adapt_exploit_artifact_endpoint(
    payload: dict[str, Any],
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    import base64 as _base64

    from broski.domain import exploit_review as exploit_review_service

    filename = str(payload.get("filename") or "").strip()
    content_b64 = str(payload.get("content_b64") or "").strip()
    cve_id = str(payload.get("cve_id") or "").strip().upper() or None
    if not filename or not content_b64:
        raise ValidationError(
            "filename and content_b64 are required", code="invalid_adapted_artifact"
        )
    try:
        raw = _base64.b64decode(content_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValidationError(
            "content_b64 is not valid base64", code="invalid_adapted_artifact"
        ) from exc
    review = exploit_review_service.quarantine_artifact(
        raw,
        filename,
        data_dir=settings.app.data_dir,
        settings=settings.exploit_review,
        metadata={
            "cve_id": cve_id,
            "source_url": str(payload.get("source_url") or "") or None,
            "note": str(payload.get("note") or "Operator-adapted lab artifact")[:2000],
            "adapted": True,
            "adapted_by": actor_id,
        },
    )
    project_id = payload.get("project_id")
    record_audit_event(
        session,
        actor_id=actor_id,
        action="exploit_artifact.adapted",
        entity_type="exploit_artifact",
        entity_id=review.sha256,
        project_id=str(project_id) if isinstance(project_id, str) and project_id else None,
        details={
            "filename": filename,
            "cve_id": cve_id,
            "sha256": review.sha256,
            "risk": review.risk,
            "source_url": payload.get("source_url"),
        },
    )
    session.commit()
    return review.snapshot()


@router.post("/exploit-artifacts/discover", status_code=status.HTTP_201_CREATED)
def discover_exploit_artifacts_endpoint(
    payload: dict[str, Any],
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    from broski.domain import exploit_review as exploit_review_service
    from broski.domain.exploit_intel import ExploitIntelProvider

    raw_cves = payload.get("cve_ids")
    if not isinstance(raw_cves, list) or not raw_cves:
        raise ValidationError("cve_ids must be a non-empty list", code="invalid_cve_ids")
    cve_ids = [str(item).strip().upper() for item in raw_cves if str(item).strip()]
    references = payload.get("references") if isinstance(payload.get("references"), list) else []
    provider = ExploitIntelProvider(settings.exploit_intel)
    candidates = [candidate.snapshot() for candidate in provider.query_cves(cve_ids, references)]
    auto_quarantine = bool(payload.get("auto_quarantine", settings.exploit_review.auto_quarantine))
    if auto_quarantine and candidates:
        candidates = exploit_review_service.queue_candidate_reviews(
            candidates,
            data_dir=settings.app.data_dir,
            settings=settings.exploit_review,
        )
    project_id = payload.get("project_id")
    project_id_value = str(project_id) if isinstance(project_id, str) and project_id else None
    record_audit_event(
        session,
        actor_id=actor_id,
        action="exploit_artifact.discovered",
        entity_type="exploit_artifact",
        entity_id="discovery",
        project_id=project_id_value,
        details={
            "cve_ids": cve_ids,
            "candidate_count": len(candidates),
            "auto_quarantine": auto_quarantine,
        },
    )
    session.commit()
    return {
        "cve_ids": cve_ids,
        "candidate_count": len(candidates),
        "auto_quarantine": auto_quarantine,
        "candidates": candidates,
    }


@router.post("/exploit-artifacts/{sha256}/decision")
def decide_exploit_artifact_endpoint(
    sha256: str,
    payload: ExploitArtifactDecisionRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    before = exploit_review_service.load_artifact_review(
        sha256, data_dir=settings.app.data_dir, settings=settings.exploit_review
    ).snapshot()
    review = exploit_review_service.review_artifact_decision(
        sha256,
        data_dir=settings.app.data_dir,
        actor_id=actor_id,
        approve=payload.approve,
        note=payload.note,
        settings=settings.exploit_review,
    )
    record_audit_event(
        session,
        actor_id=actor_id,
        action="exploit_artifact.approved" if payload.approve else "exploit_artifact.rejected",
        entity_type="exploit_artifact",
        entity_id=sha256,
        project_id=payload.project_id,
        before=before,
        after=review.snapshot(),
        details={"note": payload.note},
    )
    session.commit()
    return review.snapshot()


@router.post("/exploit-artifacts/{sha256}/validate")
def validate_exploit_artifact_endpoint(
    sha256: str,
    assessment_id: str = Query(...),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    manager_url = settings.tool_runner.manager_url or ""
    if not manager_url:
        raise ValidationError(
            "tool_runner.manager_url is not configured",
            code="artifact_validation_unavailable",
        )
    token = os.environ.get(settings.tool_runner.manager_token_env or "") or ""
    review = exploit_review_service.record_dynamic_validation(
        sha256,
        data_dir=settings.app.data_dir,
        assessment_id=assessment_id,
        actor_id=actor_id,
        manager_url=manager_url,
        manager_token=token,
        settings=settings.exploit_review,
    )
    record_audit_event(
        session,
        actor_id=actor_id,
        action="exploit_artifact.dynamic_validated",
        entity_type="exploit_artifact",
        entity_id=sha256,
        details={
            "assessment_id": assessment_id,
            "result": review.metadata.get("dynamic_validation"),
        },
    )
    session.commit()
    return review.snapshot()


@router.post("/exploit-artifacts/{sha256}/execute")
def execute_exploit_artifact_endpoint(
    sha256: str,
    payload: ExploitArtifactExecuteRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return artifact_execution_service.execute_approved_artifact(
        session,
        settings=settings,
        actor_id=actor_id,
        project_id=payload.project_id,
        sha256=sha256,
        target=payload.target,
        port=payload.port,
        protocol=payload.protocol.lower(),
        confirm=payload.confirm,
        timeout_seconds=payload.timeout_seconds,
        command=payload.command,
    )


@router.get("/projects/{project_id}/target-requests")
def list_target_requests_endpoint(
    project_id: str, session: Session = Depends(get_session)
) -> list[dict[str, Any]]:
    from broski.domain import target_requests as target_requests_service

    return target_requests_service.list_target_requests(session, project_id=project_id)


@router.post("/projects/{project_id}/target-requests", status_code=status.HTTP_201_CREATED)
def propose_target_request_endpoint(
    project_id: str,
    payload: dict[str, Any],
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> dict[str, Any]:
    from broski.domain import target_requests as target_requests_service

    return target_requests_service.propose_target_request(
        session, actor_id=actor_id, project_id=project_id, payload=payload
    )


@router.post("/target-requests/{request_id}/decision")
def decide_target_request_endpoint(
    request_id: str,
    payload: dict[str, Any],
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> dict[str, Any]:
    from broski.domain import target_requests as target_requests_service

    return target_requests_service.decide_target_request(
        session,
        actor_id=actor_id,
        request_id=request_id,
        approve=bool(payload.get("approve")),
        note=str(payload.get("note") or ""),
    )


@router.post("/projects/{project_id}/lab/commands")
def run_lab_command_endpoint(
    project_id: str,
    payload: LabCommandRequest,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    from broski.domain.exploit_artifact_execution import execute_lab_command

    return execute_lab_command(
        session,
        settings=settings,
        actor_id=actor_id,
        project_id=project_id,
        target=payload.target,
        port=payload.port,
        protocol=payload.protocol.lower(),
        command=payload.command,
        confirm=payload.confirm,
        timeout_seconds=payload.timeout_seconds,
    )
