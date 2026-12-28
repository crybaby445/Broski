"""JSON API routes for projects, authorization, scope rules, policy, and audit."""

from __future__ import annotations

import os

from fastapi import APIRouter, Depends, File, Query, UploadFile, status
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session

from broski.agents.loop import LoopSummary, resume_recon_loop, run_recon_loop
from broski.agents.orchestrator import AnalysisSummary, run_project_analysis
from broski.agents.providers import LLMProvider
from broski.api.deps import get_actor_id, get_llm_provider, get_session, get_settings
from broski.api.schemas import (
    AgentRunResponse,
    AnalysisSummaryResponse,
    ApprovalDecision,
    ApprovalResponse,
    AssetResponse,
    AuditEventResponse,
    AuthorizationResponse,
    AuthorizationUpsert,
    EvidenceResponse,
    EvidenceValidationUpdate,
    FindingResponse,
    FindingValidationUpdate,
    IngestResponse,
    JobResponse,
    LLMConfigResponse,
    LoopRunResponse,
    PolicyEvaluateRequest,
    ProjectCreate,
    ProjectResponse,
    ProjectUpdate,
    ReconLoopRequest,
    ReportApproveRequest,
    ReportCreateRequest,
    ReportPublishRequest,
    ReportResponse,
    RiskAssessmentResponse,
    ScopeRuleCreate,
    ScopeRuleResponse,
    ServiceResponse,
    ToolJobRequest,
    ToolSpecResponse,
)
from broski.core.config import Settings
from broski.db.models import (
    AgentRun,
    ApprovalRequest,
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
from broski.domain import evidence as evidence_service
from broski.domain import findings as findings_service
from broski.domain import ingestion as ingestion_service
from broski.domain import inventory as inventory_service
from broski.domain import jobs as job_service
from broski.domain import loops as loops_service
from broski.domain import projects as project_service
from broski.domain import reports as reports_service
from broski.domain.audit import list_audit_events
from broski.domain.policy import TOOL_SPECS, PolicyDecision, PolicyEngine
from broski.tools import gateway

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
def list_projects(session: Session = Depends(get_session)) -> list[AssessmentProject]:
    return project_service.list_projects(session)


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
    )


@router.get("/projects/{project_id}", response_model=ProjectResponse)
def get_project(
    project_id: str,
    session: Session = Depends(get_session),
) -> AssessmentProject:
    return project_service.get_project(session, project_id)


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
        valid_from=payload.valid_from,
        valid_until=payload.valid_until,
        authorized_targets=payload.authorized_targets,
        allowed_methods=payload.allowed_methods,
        confirm=payload.confirm,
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
) -> ScopeRule:
    return project_service.update_scope_rule(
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
) -> None:
    project_service.delete_scope_rule(
        session,
        actor_id=actor_id,
        project_id=project_id,
        rule_id=rule_id,
        confirm=confirm,
    )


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


@router.get("/projects/{project_id}/audit", response_model=list[AuditEventResponse])
def get_project_audit(
    project_id: str,
    limit: int = Query(default=200, ge=1, le=1000),
    session: Session = Depends(get_session),
) -> list[AuditEvent]:
    project_service.get_project(session, project_id)
    return list_audit_events(session, project_id=project_id, limit=limit)


@router.get("/audit", response_model=list[AuditEventResponse])
def get_audit(
    project_id: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    session: Session = Depends(get_session),
) -> list[AuditEvent]:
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
    project_id: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    session: Session = Depends(get_session),
) -> list[ApprovalRequest]:
    return job_service.list_approvals(
        session, project_id=project_id, status=status_filter
    )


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
    return loops_service.cancel_loop_run(
        session, loop_run_id=loop_run_id, actor_id=actor_id
    )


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
    format: str = Query(default="markdown", pattern="^(markdown|html)$"),
    session: Session = Depends(get_session),
) -> Response:
    report = reports_service.get_report(session, report_id)
    if format == "html":
        return HTMLResponse(content=reports_service.markdown_to_html(report.markdown_content))
    return Response(
        content=report.markdown_content,
        media_type="text/markdown",
        headers={
            "Content-Disposition": f'attachment; filename="report-{report.id}.md"'
        },
    )
