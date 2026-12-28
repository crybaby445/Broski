"""Minimal server-rendered web UI for projects, authorization, and scope."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from broski.agents.loop import resume_recon_loop, run_recon_loop
from broski.agents.master import create_assessment_plan, resume_assessment_plan
from broski.agents.orchestrator import run_project_analysis
from broski.agents.providers import LLMProvider
from broski.agents.skills import list_skill_summaries
from broski.api.deps import get_actor_id, get_llm_provider, get_session, get_settings
from broski.core.config import Settings
from broski.core.errors import BroskiError, ValidationError
from broski.db.models import ApprovalRequest, Evidence, Finding
from broski.domain import acl
from broski.domain import evidence as evidence_service
from broski.domain import findings as findings_service
from broski.domain import ingestion as ingestion_service
from broski.domain import inventory as inventory_service
from broski.domain import jobs as job_service
from broski.domain import loops as loops_service
from broski.domain import plans as plans_service
from broski.domain import projects as project_service
from broski.domain import reports as reports_service
from broski.domain import users as users_service
from broski.domain.audit import list_audit_events
from broski.domain.policy import TOOL_SPECS
from broski.tools import gateway

router = APIRouter(tags=["web"])

templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent / "templates"))

_METHOD_OPTIONS: list[dict[str, Any]] = [
    {
        "name": name,
        "tier": int(spec.tier),
        "requires_approval": spec.requires_approval,
        "description": spec.description,
    }
    for name, spec in TOOL_SPECS.items()
]


def _split_list(raw: str) -> list[str]:
    return [item.strip() for item in raw.replace("\n", ",").split(",") if item.strip()]


def _parse_datetime(raw: str, field: str) -> datetime:
    try:
        return datetime.fromisoformat(raw.strip())
    except ValueError as exc:
        raise ValidationError(f"Invalid {field} datetime", code="invalid_datetime") from exc


def _parse_int_list(raw: str, field: str) -> list[int] | None:
    items = _split_list(raw)
    if not items:
        return None
    try:
        return [int(item) for item in items]
    except ValueError as exc:
        raise ValidationError(
            f"{field} must be comma-separated integers", code="invalid_scope_rule"
        ) from exc


def _parse_optional_float(raw: str, field: str) -> float | None:
    if not raw.strip():
        return None
    try:
        return float(raw.strip())
    except ValueError as exc:
        raise ValidationError(f"{field} must be a number", code="invalid_scope_rule") from exc


def _parse_optional_int(raw: str, field: str) -> int | None:
    if not raw.strip():
        return None
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise ValidationError(f"{field} must be an integer", code="invalid_scope_rule") from exc


def _parse_optional_port(raw: str, field: str) -> int | None:
    if not raw.strip():
        return None
    try:
        port = int(raw.strip())
    except ValueError as exc:
        raise ValidationError(f"{field} must be an integer", code="invalid_port") from exc
    if not 1 <= port <= 65535:
        raise ValidationError(f"{field} must be between 1 and 65535", code="invalid_port")
    return port


def _parse_json_object(raw: str, field: str) -> dict[str, Any]:
    if not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"{field} must be valid JSON", code="invalid_parameters") from exc
    if not isinstance(parsed, dict):
        raise ValidationError(f"{field} must be a JSON object", code="invalid_parameters")
    return parsed


def _error_message(exc: Exception) -> str:
    if isinstance(exc, BroskiError):
        return exc.message
    return str(exc)


def _status_code(exc: Exception) -> int:
    if isinstance(exc, BroskiError):
        return exc.status_code
    return 422


def _render_projects(
    request: Request,
    session: Session,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    auth = getattr(request.state, "auth", None)
    projects = acl.filter_accessible_projects(
        session, project_service.list_projects(session), auth
    )
    return templates.TemplateResponse(
        request,
        "projects.html",
        {"projects": projects, "error": error},
        status_code=status_code,
    )


def _render_project_detail(
    request: Request,
    session: Session,
    project_id: str,
    *,
    error: str | None = None,
    status_code: int = 200,
    loop_notice: dict[str, str] | None = None,
) -> Response:
    project = project_service.get_project(session, project_id)
    audit_events = list_audit_events(session, project_id=project_id, limit=100)
    assets = inventory_service.list_assets(session, project_id=project_id)
    services = inventory_service.list_services(session, project_id=project_id)
    jobs = job_service.list_jobs(session, project_id=project_id)
    approvals = job_service.list_approvals(session, project_id=project_id)
    findings = findings_service.list_findings(session, project_id=project_id)
    evidences = evidence_service.list_evidence(session, project_id=project_id)
    reports = reports_service.list_reports(session, project_id=project_id)
    loop_runs = loops_service.list_loop_runs(session, project_id=project_id)
    plans = plans_service.list_plans(session, project_id=project_id)
    members = acl.list_project_members(session, project_id)
    priority_counts: dict[str, int] = {}
    for finding in findings:
        priority = (
            finding.risk_assessment.computed_priority
            if finding.risk_assessment is not None
            else finding.severity
        )
        priority_counts[priority] = priority_counts.get(priority, 0) + 1
    priority_order = ["critical", "high", "medium", "low", "info"]
    priority_max = max(priority_counts.values(), default=0) or 1
    priority_bars = [
        {
            "priority": priority,
            "count": priority_counts.get(priority, 0),
            "width": round(priority_counts.get(priority, 0) / priority_max * 100),
        }
        for priority in priority_order
    ]
    return templates.TemplateResponse(
        request,
        "project_detail.html",
        {
            "project": project,
            "audit_events": audit_events,
            "methods": _METHOD_OPTIONS,
            "assets": assets,
            "services": services,
            "asset_by_id": {asset.id: asset for asset in assets},
            "jobs": jobs,
            "approvals": approvals,
            "findings": findings,
            "evidences": evidences,
            "reports": reports,
            "loop_runs": loop_runs,
            "plans": plans,
            "members": members,
            "priority_counts": priority_counts,
            "priority_bars": priority_bars,
            "stats": {
                "assets": len(assets),
                "services": len(services),
                "findings": len(findings),
                "evidence": len(evidences),
                "jobs": len(jobs),
                "reports": len(reports),
                "pending_approvals": sum(
                    1 for approval in approvals if approval.status == "pending"
                ),
                "critical": priority_counts.get("critical", 0),
                "high": priority_counts.get("high", 0),
            },
            "loop_notice": loop_notice,
            "error": error,
        },
        status_code=status_code,
    )


def _render_plan_detail(
    request: Request,
    session: Session,
    plan_id: str,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    plan = plans_service.get_plan(session, plan_id)
    project = project_service.get_project(session, plan.project_id)
    tasks = sorted(plan.tasks, key=lambda task: task.order_index)
    completed = sum(1 for task in tasks if task.status == "completed")
    checkpoints = plans_service.list_plan_checkpoints(session, plan_id)
    return templates.TemplateResponse(
        request,
        "plan_detail.html",
        {
            "plan": plan,
            "project": project,
            "tasks": tasks,
            "completed_tasks": completed,
            "checkpoints": checkpoints,
            "error": error,
        },
        status_code=status_code,
    )


def _render_loop_detail(
    request: Request,
    session: Session,
    loop_run_id: str,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    loop_run = loops_service.get_loop_run(session, loop_run_id)
    project = project_service.get_project(session, loop_run.project_id)
    return templates.TemplateResponse(
        request,
        "loop_detail.html",
        {
            "loop_run": loop_run,
            "project": project,
            "steps": sorted(loop_run.steps, key=lambda step: step.iteration),
            "error": error,
        },
        status_code=status_code,
    )


def _render_report_detail(
    request: Request,
    session: Session,
    report_id: str,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    report = reports_service.get_report(session, report_id)
    project = project_service.get_project(session, report.project_id)
    report_html = reports_service.markdown_to_html(report.markdown_content)
    return templates.TemplateResponse(
        request,
        "report_detail.html",
        {
            "report": report,
            "project": project,
            "report_html": report_html,
            "error": error,
        },
        status_code=status_code,
    )


@router.get("/login", response_class=HTMLResponse)
def ui_login(
    request: Request,
    next: str = "/",
    settings: Settings = Depends(get_settings),
) -> Response:
    if not settings.auth.enabled:
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(
        request,
        "login.html",
        {"error": None, "next": next},
    )


@router.post("/login")
def ui_login_submit(
    request: Request,
    api_key: str = Form(...),
    next: str = Form(default="/"),
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings),
) -> Response:
    if not settings.auth.enabled:
        return RedirectResponse(url="/", status_code=303)
    user = users_service.authenticate_api_key(session, api_key)
    if user is None:
        return templates.TemplateResponse(
            request,
            "login.html",
            {"error": "Invalid or inactive API key", "next": next},
            status_code=401,
        )
    safe_next = next if next.startswith("/") and not next.startswith("//") else "/"
    response = RedirectResponse(url=safe_next, status_code=303)
    response.set_cookie(
        settings.auth.cookie_name,
        api_key.strip(),
        httponly=True,
        samesite="lax",
        secure=settings.auth.cookie_secure,
        max_age=60 * 60 * 24 * 7,
        path="/",
    )
    return response


@router.api_route("/logout", methods=["GET", "POST"])
def ui_logout(settings: Settings = Depends(get_settings)) -> Response:
    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(settings.auth.cookie_name, path="/")
    return response


@router.get("/", response_class=HTMLResponse)
def index(request: Request, session: Session = Depends(get_session)) -> Response:
    return _render_projects(request, session)


@router.get("/skills", response_class=HTMLResponse)
def ui_skills(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> Response:
    return templates.TemplateResponse(
        request,
        "skills.html",
        {"skills": list_skill_summaries(settings)},
    )


@router.post("/ui/projects")
def ui_create_project(
    request: Request,
    name: str = Form(...),
    client: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        project = project_service.create_project(
            session, actor_id=actor_id, name=name, client=client or None
        )
    except BroskiError as exc:
        return _render_projects(request, session, error=exc.message, status_code=exc.status_code)
    return RedirectResponse(url=f"/projects/{project.id}", status_code=303)


@router.post("/ui/projects/{project_id}/members")
def ui_add_project_member(
    project_id: str,
    request: Request,
    username: str = Form(...),
    role: str = Form(default="operator"),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        acl.add_project_member(
            session,
            actor_id=actor_id,
            project_id=project_id,
            username=username,
            role=role,
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request,
            session,
            project_id,
            error=_error_message(exc),
            status_code=_status_code(exc),
        )
    return RedirectResponse(url=f"/projects/{project_id}#members", status_code=303)


@router.post("/ui/projects/{project_id}/members/{member_id}/delete")
def ui_remove_project_member(
    project_id: str,
    member_id: str,
    request: Request,
    confirm: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        if confirm != "true":
            raise ValidationError(
                "Confirmation required to remove a project member",
                code="confirmation_required",
            )
        acl.remove_project_member(
            session,
            actor_id=actor_id,
            project_id=project_id,
            member_id=member_id,
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request,
            session,
            project_id,
            error=_error_message(exc),
            status_code=_status_code(exc),
        )
    return RedirectResponse(url=f"/projects/{project_id}#members", status_code=303)


@router.get("/projects/{project_id}", response_class=HTMLResponse)
def ui_project_detail(
    project_id: str,
    request: Request,
    session: Session = Depends(get_session),
) -> Response:
    try:
        loop_notice: dict[str, str] | None = None
        if "loop_status" in request.query_params:
            loop_notice = {
                "status": request.query_params.get("loop_status", ""),
                "reason": request.query_params.get("loop_reason", ""),
                "iterations": request.query_params.get("loop_iterations", "0"),
                "loop_run_id": request.query_params.get("loop_run_id", ""),
            }
        return _render_project_detail(
            request, session, project_id, loop_notice=loop_notice
        )
    except BroskiError as exc:
        return _render_projects(request, session, error=exc.message, status_code=exc.status_code)


@router.post("/ui/projects/{project_id}/authorization")
def ui_upsert_authorization(
    project_id: str,
    request: Request,
    authorizer: str = Form(...),
    approval_reference: str = Form(...),
    authorized_targets: str = Form(...),
    allowed_methods: list[str] = Form(default=[]),
    confirm: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        project_service.set_authorization(
            session,
            actor_id=actor_id,
            project_id=project_id,
            authorizer=authorizer,
            approval_reference=approval_reference,
            authorized_targets=_split_list(authorized_targets),
            allowed_methods=allowed_methods,
            confirm=confirm == "true",
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request, session, project_id, error=_error_message(exc), status_code=_status_code(exc)
        )
    return RedirectResponse(url=f"/projects/{project_id}", status_code=303)


@router.post("/ui/projects/{project_id}/authorization/document")
async def ui_upload_authorization_document(
    project_id: str,
    request: Request,
    document: UploadFile = File(...),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> Response:
    try:
        content = await document.read()
        project_service.upload_authorization_document(
            session,
            actor_id=actor_id,
            project_id=project_id,
            data_dir=settings.app.data_dir,
            filename=document.filename or "authorization",
            content=content,
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request, session, project_id, error=_error_message(exc), status_code=_status_code(exc)
        )
    return RedirectResponse(url=f"/projects/{project_id}", status_code=303)


@router.post("/ui/projects/{project_id}/scope-rules")
def ui_add_scope_rule(
    project_id: str,
    request: Request,
    action: str = Form(...),
    target_type: str = Form(...),
    target_value: str = Form(...),
    ports: str = Form(default=""),
    protocols: str = Form(default=""),
    methods: list[str] = Form(default=[]),
    max_rate_per_second: str = Form(default=""),
    max_concurrency: str = Form(default=""),
    confirm: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        project_service.add_scope_rule(
            session,
            actor_id=actor_id,
            project_id=project_id,
            action=action,
            target_type=target_type,
            target_value=target_value,
            ports=_parse_int_list(ports, "ports"),
            protocols=_split_list(protocols) or None,
            methods=methods or None,
            max_rate_per_second=_parse_optional_float(max_rate_per_second, "max_rate_per_second"),
            max_concurrency=_parse_optional_int(max_concurrency, "max_concurrency"),
            confirm=confirm == "true",
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request, session, project_id, error=_error_message(exc), status_code=_status_code(exc)
        )
    return RedirectResponse(url=f"/projects/{project_id}", status_code=303)


@router.post("/ui/projects/{project_id}/scope-rules/{rule_id}/delete")
def ui_delete_scope_rule(
    project_id: str,
    rule_id: str,
    request: Request,
    confirm: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        project_service.delete_scope_rule(
            session,
            actor_id=actor_id,
            project_id=project_id,
            rule_id=rule_id,
            confirm=confirm == "true",
        )
    except BroskiError as exc:
        return _render_project_detail(
            request, session, project_id, error=exc.message, status_code=exc.status_code
        )
    return RedirectResponse(url=f"/projects/{project_id}", status_code=303)


@router.post("/ui/projects/{project_id}/ingest")
async def ui_ingest_report(
    project_id: str,
    request: Request,
    file: UploadFile = File(...),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> Response:
    try:
        content = await file.read()
        ingestion_service.ingest_report(
            session,
            data_dir=settings.app.data_dir,
            actor_id=actor_id,
            project_id=project_id,
            filename=file.filename or "report",
            content=content,
        )
        run_project_analysis(
            session,
            settings=settings,
            project_id=project_id,
            actor_id=actor_id,
            provider=provider,
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request, session, project_id, error=_error_message(exc), status_code=_status_code(exc)
        )
    return RedirectResponse(url=f"/projects/{project_id}", status_code=303)


@router.post("/ui/projects/{project_id}/jobs")
def ui_submit_job(
    project_id: str,
    request: Request,
    method: str = Form(...),
    target: str = Form(...),
    port: str = Form(default=""),
    protocol: str = Form(default=""),
    parameters: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> Response:
    try:
        gateway.submit_tool_job(
            session,
            settings=settings,
            actor_id=actor_id,
            project_id=project_id,
            method=method,
            target=target,
            port=_parse_optional_port(port, "port"),
            protocol=protocol.strip().lower() or None,
            parameters=_parse_json_object(parameters, "parameters"),
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request, session, project_id, error=_error_message(exc), status_code=_status_code(exc)
        )
    return RedirectResponse(url=f"/projects/{project_id}", status_code=303)


def _decide_approval_ui(
    request: Request,
    session: Session,
    approval_id: str,
    *,
    approve: bool,
    actor_id: str,
    reason: str | None,
) -> Response:
    try:
        approval = job_service.decide_approval(
            session,
            actor_id=actor_id,
            approval_id=approval_id,
            approve=approve,
            reason=reason,
        )
    except BroskiError as exc:
        existing = session.get(ApprovalRequest, approval_id)
        if existing is not None:
            return _render_project_detail(
                request,
                session,
                existing.project_id,
                error=exc.message,
                status_code=exc.status_code,
            )
        return _render_projects(
            request, session, error=exc.message, status_code=exc.status_code
        )
    return RedirectResponse(url=f"/projects/{approval.job.project_id}", status_code=303)


@router.post("/ui/approvals/{approval_id}/approve")
def ui_approve_approval(
    approval_id: str,
    request: Request,
    reason: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    return _decide_approval_ui(
        request,
        session,
        approval_id,
        approve=True,
        actor_id=actor_id,
        reason=reason.strip() or None,
    )


@router.post("/ui/approvals/{approval_id}/deny")
def ui_deny_approval(
    approval_id: str,
    request: Request,
    reason: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    return _decide_approval_ui(
        request,
        session,
        approval_id,
        approve=False,
        actor_id=actor_id,
        reason=reason.strip() or None,
    )


@router.post("/ui/findings/{finding_id}/validation")
def ui_validate_finding(
    finding_id: str,
    request: Request,
    validation_status: str = Form(...),
    note: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        finding = findings_service.update_finding_validation(
            session,
            actor_id=actor_id,
            finding_id=finding_id,
            validation_status=validation_status,
            note=note.strip() or None,
        )
    except BroskiError as exc:
        existing = session.get(Finding, finding_id)
        if existing is not None:
            return _render_project_detail(
                request,
                session,
                existing.project_id,
                error=exc.message,
                status_code=exc.status_code,
            )
        return _render_projects(
            request, session, error=exc.message, status_code=exc.status_code
        )
    return RedirectResponse(url=f"/projects/{finding.project_id}", status_code=303)


@router.post("/ui/evidence/{evidence_id}/validation")
def ui_validate_evidence(
    evidence_id: str,
    request: Request,
    validation_status: str = Form(...),
    note: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        evidence = findings_service.update_evidence_validation(
            session,
            actor_id=actor_id,
            evidence_id=evidence_id,
            validation_status=validation_status,
            note=note.strip() or None,
        )
    except BroskiError as exc:
        existing = session.get(Evidence, evidence_id)
        if existing is not None:
            return _render_project_detail(
                request,
                session,
                existing.project_id,
                error=exc.message,
                status_code=exc.status_code,
            )
        return _render_projects(
            request, session, error=exc.message, status_code=exc.status_code
        )
    return RedirectResponse(url=f"/projects/{evidence.project_id}", status_code=303)


@router.post("/ui/projects/{project_id}/loops/recon")
def ui_run_recon_loop(
    project_id: str,
    request: Request,
    max_iterations: str = Form(default="3"),
    background: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> Response:
    try:
        try:
            iterations = int(max_iterations.strip())
        except ValueError as exc:
            raise ValidationError(
                "max_iterations must be an integer", code="invalid_loop_config"
            ) from exc
        summary = run_recon_loop(
            session,
            settings=settings,
            project_id=project_id,
            actor_id=actor_id,
            provider=provider,
            max_iterations=iterations,
            background=background == "true",
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request, session, project_id, error=_error_message(exc), status_code=_status_code(exc)
        )
    query = urlencode(
        {
            "loop_status": summary.status,
            "loop_reason": summary.stop_reason,
            "loop_iterations": str(summary.iterations),
            "loop_run_id": summary.loop_run_id or "",
        }
    )
    return RedirectResponse(
        url=f"/projects/{project_id}?{query}", status_code=303
    )


@router.get("/loops/{loop_run_id}", response_class=HTMLResponse)
def ui_loop_detail(
    loop_run_id: str,
    request: Request,
    session: Session = Depends(get_session),
) -> Response:
    try:
        return _render_loop_detail(request, session, loop_run_id)
    except BroskiError as exc:
        return _render_projects(
            request, session, error=exc.message, status_code=exc.status_code
        )


@router.post("/ui/loops/{loop_run_id}/resume")
def ui_resume_loop(
    loop_run_id: str,
    request: Request,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> Response:
    try:
        resume_recon_loop(
            session,
            settings=settings,
            loop_run_id=loop_run_id,
            actor_id=actor_id,
            provider=provider,
        )
    except (BroskiError, ValueError) as exc:
        return _render_loop_detail(
            request, session, loop_run_id, error=_error_message(exc), status_code=_status_code(exc)
        )
    return RedirectResponse(url=f"/loops/{loop_run_id}", status_code=303)


@router.post("/ui/loops/{loop_run_id}/cancel")
def ui_cancel_loop(
    loop_run_id: str,
    request: Request,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        loops_service.cancel_loop_run(
            session, loop_run_id=loop_run_id, actor_id=actor_id
        )
    except BroskiError as exc:
        return _render_loop_detail(
            request, session, loop_run_id, error=exc.message, status_code=exc.status_code
        )
    return RedirectResponse(url=f"/loops/{loop_run_id}", status_code=303)


@router.post("/ui/projects/{project_id}/plans")
def ui_create_plan(
    project_id: str,
    request: Request,
    objective: str = Form(default=""),
    max_tasks: str = Form(default="8"),
    allow_recon_loop: str | None = Form(default=None),
    background: str | None = Form(default=None),
    scheduled_for: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> Response:
    try:
        try:
            max_tasks_value = int(max_tasks.strip())
        except ValueError as exc:
            raise ValidationError(
                "max_tasks must be an integer", code="invalid_plan_config"
            ) from exc
        scheduled_value = (
            _parse_datetime(scheduled_for, "scheduled_for")
            if scheduled_for.strip()
            else None
        )
        plan = create_assessment_plan(
            session,
            settings=settings,
            project_id=project_id,
            actor_id=actor_id,
            objective=objective or None,
            max_tasks=max_tasks_value,
            allow_recon_loop=allow_recon_loop == "true",
            background=background == "true",
            scheduled_for=scheduled_value,
            provider=provider,
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request, session, project_id, error=_error_message(exc), status_code=_status_code(exc)
        )
    return RedirectResponse(url=f"/plans/{plan.id}", status_code=303)


@router.get("/plans/{plan_id}", response_class=HTMLResponse)
def ui_plan_detail(
    plan_id: str,
    request: Request,
    session: Session = Depends(get_session),
) -> Response:
    try:
        return _render_plan_detail(request, session, plan_id)
    except BroskiError as exc:
        return _render_projects(
            request, session, error=exc.message, status_code=exc.status_code
        )


@router.post("/ui/plans/{plan_id}/resume")
def ui_resume_plan(
    plan_id: str,
    request: Request,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> Response:
    try:
        resume_assessment_plan(
            session,
            settings=settings,
            plan_id=plan_id,
            actor_id=actor_id,
            provider=provider,
        )
    except (BroskiError, ValueError) as exc:
        return _render_plan_detail(
            request, session, plan_id, error=_error_message(exc), status_code=_status_code(exc)
        )
    return RedirectResponse(url=f"/plans/{plan_id}", status_code=303)


@router.post("/ui/plans/{plan_id}/archive")
def ui_archive_plan(
    plan_id: str,
    request: Request,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        plans_service.archive_plan(session, plan_id=plan_id, actor_id=actor_id)
    except BroskiError as exc:
        return _render_plan_detail(
            request, session, plan_id, error=exc.message, status_code=exc.status_code
        )
    return RedirectResponse(url=f"/plans/{plan_id}", status_code=303)


@router.post("/ui/plans/{plan_id}/cancel")
def ui_cancel_plan(
    plan_id: str,
    request: Request,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        plans_service.cancel_plan(session, plan_id=plan_id, actor_id=actor_id)
    except BroskiError as exc:
        return _render_plan_detail(
            request, session, plan_id, error=exc.message, status_code=exc.status_code
        )
    return RedirectResponse(url=f"/plans/{plan_id}", status_code=303)


@router.post("/ui/projects/{project_id}/reports")
def ui_generate_report(
    project_id: str,
    request: Request,
    report_type: str = Form(...),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        report = reports_service.generate_report(
            session,
            actor_id=actor_id,
            project_id=project_id,
            report_type=report_type,
        )
    except BroskiError as exc:
        return _render_project_detail(
            request, session, project_id, error=exc.message, status_code=exc.status_code
        )
    return RedirectResponse(url=f"/reports/{report.id}", status_code=303)


@router.get("/reports/{report_id}", response_class=HTMLResponse)
def ui_report_detail(
    report_id: str,
    request: Request,
    session: Session = Depends(get_session),
) -> Response:
    try:
        return _render_report_detail(request, session, report_id)
    except BroskiError as exc:
        return _render_projects(
            request, session, error=exc.message, status_code=exc.status_code
        )


@router.post("/ui/reports/{report_id}/approve")
def ui_approve_report(
    report_id: str,
    request: Request,
    note: str = Form(default=""),
    confirm: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        reports_service.approve_report(
            session,
            actor_id=actor_id,
            report_id=report_id,
            confirm=confirm == "true",
            note=note.strip() or None,
        )
    except BroskiError as exc:
        return _render_report_detail(
            request, session, report_id, error=exc.message, status_code=exc.status_code
        )
    return RedirectResponse(url=f"/reports/{report_id}", status_code=303)


@router.post("/ui/reports/{report_id}/publish")
def ui_publish_report(
    report_id: str,
    request: Request,
    confirm: str | None = Form(default=None),
    acknowledge_unverified: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        reports_service.publish_report(
            session,
            actor_id=actor_id,
            report_id=report_id,
            confirm=confirm == "true",
            acknowledge_unverified=acknowledge_unverified == "true",
        )
    except BroskiError as exc:
        return _render_report_detail(
            request, session, report_id, error=exc.message, status_code=exc.status_code
        )
    return RedirectResponse(url=f"/reports/{report_id}", status_code=303)


@router.get("/reports/{report_id}/download")
def ui_download_report(report_id: str, session: Session = Depends(get_session)) -> Response:
    report = reports_service.get_report(session, report_id)
    return Response(
        content=report.markdown_content,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="report-{report.id}.md"'},
    )
