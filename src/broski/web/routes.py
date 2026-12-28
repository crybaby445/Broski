"""Minimal server-rendered web UI for projects, authorization, and scope."""

from __future__ import annotations

import json
import math
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from broski.agents.loop import resume_recon_loop, run_recon_loop
from broski.agents.master import create_assessment_plan, resume_assessment_plan
from broski.agents.orchestrator import run_project_analysis
from broski.agents.providers import LLMProvider
from broski.agents.recon_specialists import run_recon_analysis_suite
from broski.agents.research_specialists import run_research_analysis_suite
from broski.agents.skills import list_skill_summaries
from broski.agents.validation_specialists import run_validation_analysis_suite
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
from broski.domain import recon as recon_service
from broski.domain import reports as reports_service
from broski.domain import research as research_service
from broski.domain import users as users_service
from broski.domain import validation as validation_service
from broski.domain.audit import list_audit_events
from broski.domain.nuclei_templates import discover_nuclei_templates
from broski.domain.policy import TOOL_SPECS
from broski.tools import gateway
from broski.tools.adapters.external import resolve_repo_path

router = APIRouter(tags=["web"])

templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent / "templates"))


def _pretty_json(value: Any) -> str:
    if value is None:
        return ""
    return json.dumps(value, indent=2, sort_keys=True, default=str)


templates.env.filters["prettyjson"] = _pretty_json

_NUCLEI_SEVERITIES = ["info", "low", "medium", "high", "critical"]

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


COLLECTION_META: dict[str, tuple[str, str]] = {
    "findings": (
        "Findings",
        "All findings across accessible projects, with validation and risk priority.",
    ),
    "assets": (
        "Assets & services",
        "Inventory discovered or imported across accessible projects.",
    ),
    "evidence": (
        "Evidence",
        "SHA-256 hashed evidence artifacts across accessible projects.",
    ),
    "jobs": (
        "Jobs & approvals",
        "Tool execution jobs and pending operator approvals across accessible projects.",
    ),
    "plans": (
        "Assessment plans",
        "Master orchestrator plans and their workflow status across accessible projects.",
    ),
    "loops": (
        "Recon loops",
        "Bounded reconnaissance loop runs across accessible projects.",
    ),
    "reports": (
        "Reports",
        "Generated draft, approved, and published reports across accessible projects.",
    ),
    "research": (
        "Research",
        "Research intelligence items, CVE/CWE mappings, and known-exploitation "
        "context across accessible projects.",
    ),
    "validation": (
        "Validation",
        "Evidence-based confirmation and refutation of research items across "
        "accessible projects.",
    ),
    "audit": (
        "Audit log",
        "Append-only audit trail for projects you can access.",
    ),
}


def _accessible_projects(
    session: Session, request: Request
) -> list[Any]:
    auth = getattr(request.state, "auth", None)
    return acl.filter_accessible_projects(
        session, project_service.list_projects(session), auth
    )


def _paginate(
    items: list[Any], *, page: int, per_page: int
) -> tuple[list[Any], dict[str, Any]]:
    total = len(items)
    pages = max(1, math.ceil(total / per_page))
    current = min(max(page, 1), pages)
    start = (current - 1) * per_page
    pager = {
        "page": current,
        "per_page": per_page,
        "total": total,
        "pages": pages,
        "has_prev": current > 1,
        "has_next": current < pages,
        "prev_page": max(1, current - 1),
        "next_page": min(pages, current + 1),
    }
    return items[start : start + per_page], pager


def _safe_next(value: str | None, fallback: str) -> str:
    if value and value.startswith("/") and not value.startswith("//"):
        return value
    return fallback


def _render_collection(
    request: Request,
    page_key: str,
    **context: Any,
) -> Response:
    title, subtitle = COLLECTION_META[page_key]
    return templates.TemplateResponse(
        request,
        "collection.html",
        {
            "page_key": page_key,
            "title": title,
            "subtitle": subtitle,
            **context,
        },
    )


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


def _nuclei_template_context(request: Request) -> dict[str, Any]:
    settings = getattr(request.app.state, "settings", None)
    if not isinstance(settings, Settings):
        return {
            "nuclei_templates": [],
            "nuclei_tags": [],
            "nuclei_severities": _NUCLEI_SEVERITIES,
            "nuclei_template_warnings": ["Application settings unavailable"],
        }
    catalog = discover_nuclei_templates(
        resolve_repo_path(settings.tools.nuclei_templates_dir)
    )
    return {
        "nuclei_templates": catalog.templates,
        "nuclei_tags": sorted(
            {tag for template in catalog.templates for tag in template.tags}
        ),
        "nuclei_severities": _NUCLEI_SEVERITIES,
        "nuclei_template_warnings": catalog.warnings,
    }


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
    recon_endpoints = recon_service.list_endpoints(session, project_id=project_id)
    recon_coverage = recon_service.list_coverage(session, project_id=project_id)
    recon_leads = recon_service.list_leads(session, project_id=project_id)
    recon_gaps = recon_service.derive_recon_gaps(session, project)
    research_snapshot = research_service.research_snapshot(session, project)
    research_items = research_service.list_research_items(
        session, project_id=project_id
    )
    validation_snapshot = validation_service.validation_snapshot(session, project)
    validation_records = validation_service.list_validation_records(
        session, project_id=project_id
    )
    research_title_by_id = {item.id: item.title for item in research_items}
    validation_by_research = {
        record.research_item_id: record for record in validation_records
    }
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
    nuclei_context = _nuclei_template_context(request)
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
            "recon_endpoints": recon_endpoints,
            "recon_coverage": recon_coverage,
            "recon_leads": recon_leads,
            "recon_gaps": recon_gaps,
            "research_snapshot": research_snapshot,
            "research_items": research_items,
            "research_gaps": research_snapshot.get("gaps", []),
            "validation_snapshot": validation_snapshot,
            "validation_records": validation_records,
            "validation_by_research": validation_by_research,
            "research_title_by_id": research_title_by_id,
            "validation_gaps": validation_snapshot.get("gaps", []),
            "priority_counts": priority_counts,
            "priority_bars": priority_bars,
            **nuclei_context,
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
    steps = sorted(loop_run.steps, key=lambda step: step.iteration)
    jobs_by_id: dict[str, Any] = {}
    for step in steps:
        if step.job_id and step.job_id not in jobs_by_id:
            try:
                jobs_by_id[step.job_id] = job_service.get_job(session, step.job_id)
            except BroskiError:
                continue
    return templates.TemplateResponse(
        request,
        "loop_detail.html",
        {
            "loop_run": loop_run,
            "project": project,
            "steps": steps,
            "jobs_by_id": jobs_by_id,
            "error": error,
        },
        status_code=status_code,
    )


def _render_finding_detail(
    request: Request,
    session: Session,
    finding_id: str,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    finding = findings_service.get_finding(session, finding_id)
    project = project_service.get_project(session, finding.project_id)
    evidence_by_id = {
        item.id: item
        for item in evidence_service.list_evidence(
            session, project_id=finding.project_id
        )
    }
    linked_evidence = [
        evidence_by_id[evidence_id]
        for evidence_id in finding.evidence_ids
        if evidence_id in evidence_by_id
    ]
    missing_evidence_ids = [
        evidence_id
        for evidence_id in finding.evidence_ids
        if evidence_id not in evidence_by_id
    ]
    return templates.TemplateResponse(
        request,
        "finding_detail.html",
        {
            "finding": finding,
            "project": project,
            "risk": finding.risk_assessment,
            "linked_evidence": linked_evidence,
            "missing_evidence_ids": missing_evidence_ids,
            "source_job_id": (finding.details or {}).get("job_id"),
            "error": error,
        },
        status_code=status_code,
    )


def _render_research_detail(
    request: Request,
    session: Session,
    research_item_id: str,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    item = research_service.get_research_item(session, research_item_id)
    project = project_service.get_project(session, item.project_id)
    evidence_by_id = {
        evidence.id: evidence
        for evidence in evidence_service.list_evidence(
            session, project_id=item.project_id
        )
    }
    finding_by_id = {
        finding.id: finding
        for finding in findings_service.list_findings(
            session, project_id=item.project_id
        )
    }
    linked_evidence = [
        evidence_by_id[evidence_id]
        for evidence_id in item.evidence_ids
        if evidence_id in evidence_by_id
    ]
    linked_findings = [
        finding_by_id[finding_id]
        for finding_id in item.finding_ids
        if finding_id in finding_by_id
    ]
    missing_evidence_ids = [
        evidence_id
        for evidence_id in item.evidence_ids
        if evidence_id not in evidence_by_id
    ]
    missing_finding_ids = [
        finding_id
        for finding_id in item.finding_ids
        if finding_id not in finding_by_id
    ]
    validation_record = validation_service.get_validation_record_for_item(
        session, project_id=item.project_id, research_item_id=item.id
    )
    return templates.TemplateResponse(
        request,
        "research_detail.html",
        {
            "item": item,
            "project": project,
            "linked_evidence": linked_evidence,
            "linked_findings": linked_findings,
            "missing_evidence_ids": missing_evidence_ids,
            "missing_finding_ids": missing_finding_ids,
            "validation_record": validation_record,
            "error": error,
        },
        status_code=status_code,
    )


def _render_validation_detail(
    request: Request,
    session: Session,
    record_id: str,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    record = validation_service.get_validation_record(session, record_id)
    project = project_service.get_project(session, record.project_id)
    item = research_service.get_research_item(session, record.research_item_id)
    evidence_by_id = {
        evidence.id: evidence
        for evidence in evidence_service.list_evidence(
            session, project_id=record.project_id
        )
    }
    finding_by_id = {
        finding.id: finding
        for finding in findings_service.list_findings(
            session, project_id=record.project_id
        )
    }
    linked_evidence = [
        evidence_by_id[evidence_id]
        for evidence_id in record.evidence_ids
        if evidence_id in evidence_by_id
    ]
    linked_findings = [
        finding_by_id[finding_id]
        for finding_id in record.finding_ids
        if finding_id in finding_by_id
    ]
    return templates.TemplateResponse(
        request,
        "validation_detail.html",
        {
            "record": record,
            "project": project,
            "item": item,
            "linked_evidence": linked_evidence,
            "linked_findings": linked_findings,
            "error": error,
        },
        status_code=status_code,
    )


def _render_job_detail(
    request: Request,
    session: Session,
    job_id: str,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    job = job_service.get_job(session, job_id)
    project = project_service.get_project(session, job.project_id)
    return templates.TemplateResponse(
        request,
        "job_detail.html",
        {
            "job": job,
            "project": project,
            "evidences": sorted(
                job.evidences, key=lambda item: item.created_at, reverse=True
            ),
            "error": error,
        },
        status_code=status_code,
    )


def _evidence_artifact_path(evidence: Evidence, settings: Settings) -> Path | None:
    data_root = settings.app.data_dir.resolve()
    path = (data_root / evidence.artifact_path).resolve()
    if not path.is_relative_to(data_root) or not path.is_file():
        return None
    return path


def _render_evidence_detail(
    request: Request,
    session: Session,
    evidence_id: str,
    *,
    settings: Settings,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    evidence = evidence_service.get_evidence(session, evidence_id)
    project = project_service.get_project(session, evidence.project_id)
    path = _evidence_artifact_path(evidence, settings)
    preview = ""
    preview_truncated = False
    preview_unavailable = path is None
    if path is not None:
        raw = path.read_bytes()
        preview_truncated = len(raw) > 100_000
        preview = raw[:100_000].decode("utf-8", errors="replace")
    return templates.TemplateResponse(
        request,
        "evidence_detail.html",
        {
            "evidence": evidence,
            "project": project,
            "preview": preview,
            "preview_truncated": preview_truncated,
            "preview_unavailable": preview_unavailable,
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


@router.get("/findings", response_class=HTMLResponse)
def ui_findings(
    request: Request,
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=50, ge=1, le=200),
    session: Session = Depends(get_session),
) -> Response:
    projects = _accessible_projects(session, request)
    project_names = {project.id: project.name for project in projects}
    findings: list[Any] = []
    for project in projects:
        findings.extend(
            findings_service.list_findings(session, project_id=project.id)
        )
    findings.sort(key=lambda item: item.created_at, reverse=True)
    findings, pagination = _paginate(findings, page=page, per_page=per_page)
    return _render_collection(
        request,
        "findings",
        findings=findings,
        pagination=pagination,
        project_names=project_names,
    )


@router.get("/findings/{finding_id}", response_class=HTMLResponse)
def ui_finding_detail(
    finding_id: str,
    request: Request,
    session: Session = Depends(get_session),
) -> Response:
    try:
        return _render_finding_detail(request, session, finding_id)
    except BroskiError as exc:
        return _render_projects(
            request, session, error=exc.message, status_code=exc.status_code
        )


@router.get("/research", response_class=HTMLResponse)
def ui_research(
    request: Request,
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=50, ge=1, le=200),
    session: Session = Depends(get_session),
) -> Response:
    projects = _accessible_projects(session, request)
    project_names = {project.id: project.name for project in projects}
    research_items: list[Any] = []
    for project in projects:
        research_items.extend(
            research_service.list_research_items(session, project_id=project.id)
        )
    research_items.sort(key=lambda item: item.first_seen, reverse=True)
    research_items, pagination = _paginate(
        research_items, page=page, per_page=per_page
    )
    validation_by_research = {
        record.research_item_id: record
        for project in projects
        for record in validation_service.list_validation_records(
            session, project_id=project.id
        )
    }
    return _render_collection(
        request,
        "research",
        research_items=research_items,
        validation_by_research=validation_by_research,
        pagination=pagination,
        project_names=project_names,
    )


@router.get("/research/{research_item_id}", response_class=HTMLResponse)
def ui_research_detail(
    research_item_id: str,
    request: Request,
    session: Session = Depends(get_session),
) -> Response:
    try:
        return _render_research_detail(request, session, research_item_id)
    except BroskiError as exc:
        return _render_projects(
            request, session, error=exc.message, status_code=exc.status_code
        )


@router.get("/validation", response_class=HTMLResponse)
def ui_validation(
    request: Request,
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=50, ge=1, le=200),
    session: Session = Depends(get_session),
) -> Response:
    projects = _accessible_projects(session, request)
    project_names = {project.id: project.name for project in projects}
    research_titles: dict[str, str] = {}
    for project in projects:
        for item in research_service.list_research_items(
            session, project_id=project.id
        ):
            research_titles[item.id] = item.title
    records = [
        record
        for record in validation_service.list_validation_records(session)
        if record.project_id in project_names
    ]
    records.sort(key=lambda record: record.checked_at, reverse=True)
    records, pagination = _paginate(records, page=page, per_page=per_page)
    return _render_collection(
        request,
        "validation",
        validation_records=records,
        pagination=pagination,
        project_names=project_names,
        research_titles=research_titles,
    )


@router.get("/validation/{record_id}", response_class=HTMLResponse)
def ui_validation_detail(
    record_id: str,
    request: Request,
    session: Session = Depends(get_session),
) -> Response:
    try:
        return _render_validation_detail(request, session, record_id)
    except BroskiError as exc:
        return _render_projects(
            request, session, error=exc.message, status_code=exc.status_code
        )


@router.get("/assets", response_class=HTMLResponse)
def ui_assets(
    request: Request,
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=50, ge=1, le=200),
    services_page: int = Query(default=1, ge=1),
    session: Session = Depends(get_session),
) -> Response:
    projects = _accessible_projects(session, request)
    project_names = {project.id: project.name for project in projects}
    assets: list[Any] = []
    services: list[Any] = []
    for project in projects:
        assets.extend(inventory_service.list_assets(session, project_id=project.id))
        services.extend(
            inventory_service.list_services(session, project_id=project.id)
        )
    assets, assets_pagination = _paginate(assets, page=page, per_page=per_page)
    services, services_pagination = _paginate(
        services, page=services_page, per_page=per_page
    )
    return _render_collection(
        request,
        "assets",
        assets=assets,
        services=services,
        pagination=assets_pagination,
        services_pagination=services_pagination,
        project_names=project_names,
    )


@router.get("/evidence", response_class=HTMLResponse)
def ui_evidence(
    request: Request,
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=50, ge=1, le=200),
    session: Session = Depends(get_session),
) -> Response:
    projects = _accessible_projects(session, request)
    project_names = {project.id: project.name for project in projects}
    allowed = set(project_names)
    evidences = [
        item
        for item in evidence_service.list_evidence(session)
        if item.project_id in allowed
    ]
    evidences, pagination = _paginate(evidences, page=page, per_page=per_page)
    return _render_collection(
        request,
        "evidence",
        evidences=evidences,
        pagination=pagination,
        project_names=project_names,
    )


@router.get("/evidence/{evidence_id}", response_class=HTMLResponse)
def ui_evidence_detail(
    evidence_id: str,
    request: Request,
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings),
) -> Response:
    try:
        return _render_evidence_detail(
            request, session, evidence_id, settings=settings
        )
    except BroskiError as exc:
        return _render_projects(
            request, session, error=exc.message, status_code=exc.status_code
        )


@router.get("/evidence/{evidence_id}/download")
def ui_evidence_download(
    evidence_id: str,
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings),
) -> Response:
    evidence = evidence_service.get_evidence(session, evidence_id)
    path = _evidence_artifact_path(evidence, settings)
    if path is None:
        raise BroskiError(
            "Evidence artifact is unavailable",
            code="evidence_unavailable",
            status_code=404,
        )
    media_type = (
        "application/json"
        if evidence.filename.endswith(".json")
        else "text/plain; charset=utf-8"
    )
    return Response(
        content=path.read_bytes(),
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{evidence.filename}"'
        },
    )


@router.get("/jobs", response_class=HTMLResponse)
def ui_jobs(
    request: Request,
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=50, ge=1, le=200),
    approvals_page: int = Query(default=1, ge=1),
    session: Session = Depends(get_session),
) -> Response:
    projects = _accessible_projects(session, request)
    project_names = {project.id: project.name for project in projects}
    allowed = set(project_names)
    jobs = [
        item for item in job_service.list_jobs(session) if item.project_id in allowed
    ]
    approvals = [
        item
        for item in job_service.list_approvals(session)
        if item.project_id in allowed
    ]
    jobs, jobs_pagination = _paginate(jobs, page=page, per_page=per_page)
    approvals, approvals_pagination = _paginate(
        approvals, page=approvals_page, per_page=per_page
    )
    return _render_collection(
        request,
        "jobs",
        jobs=jobs,
        approvals=approvals,
        pagination=jobs_pagination,
        approvals_pagination=approvals_pagination,
        project_names=project_names,
    )


@router.get("/jobs/{job_id}", response_class=HTMLResponse)
def ui_job_detail(
    job_id: str,
    request: Request,
    session: Session = Depends(get_session),
) -> Response:
    try:
        return _render_job_detail(request, session, job_id)
    except BroskiError as exc:
        return _render_projects(
            request, session, error=exc.message, status_code=exc.status_code
        )


@router.get("/plans", response_class=HTMLResponse)
def ui_plans(
    request: Request,
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=50, ge=1, le=200),
    session: Session = Depends(get_session),
) -> Response:
    projects = _accessible_projects(session, request)
    project_names = {project.id: project.name for project in projects}
    plans: list[Any] = []
    for project in projects:
        plans.extend(plans_service.list_plans(session, project_id=project.id))
    plans.sort(key=lambda item: item.created_at, reverse=True)
    plans, pagination = _paginate(plans, page=page, per_page=per_page)
    return _render_collection(
        request,
        "plans",
        plans=plans,
        pagination=pagination,
        project_names=project_names,
    )


@router.get("/loops", response_class=HTMLResponse)
def ui_loops(
    request: Request,
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=50, ge=1, le=200),
    session: Session = Depends(get_session),
) -> Response:
    projects = _accessible_projects(session, request)
    project_names = {project.id: project.name for project in projects}
    loop_runs: list[Any] = []
    for project in projects:
        loop_runs.extend(
            loops_service.list_loop_runs(session, project_id=project.id)
        )
    loop_runs.sort(key=lambda item: item.created_at, reverse=True)
    loop_runs, pagination = _paginate(loop_runs, page=page, per_page=per_page)
    return _render_collection(
        request,
        "loops",
        loop_runs=loop_runs,
        pagination=pagination,
        project_names=project_names,
    )


@router.get("/reports", response_class=HTMLResponse)
def ui_reports(
    request: Request,
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=50, ge=1, le=200),
    session: Session = Depends(get_session),
) -> Response:
    projects = _accessible_projects(session, request)
    project_names = {project.id: project.name for project in projects}
    reports: list[Any] = []
    for project in projects:
        reports.extend(reports_service.list_reports(session, project_id=project.id))
    reports.sort(key=lambda item: item.created_at, reverse=True)
    reports, pagination = _paginate(reports, page=page, per_page=per_page)
    return _render_collection(
        request,
        "reports",
        reports=reports,
        pagination=pagination,
        project_names=project_names,
    )


@router.get("/audit", response_class=HTMLResponse)
def ui_audit(
    request: Request,
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=50, ge=1, le=200),
    session: Session = Depends(get_session),
) -> Response:
    projects = _accessible_projects(session, request)
    project_names = {project.id: project.name for project in projects}
    auth = getattr(request.state, "auth", None)
    allowed = acl.accessible_project_ids(session, auth)
    events = []
    for event in list_audit_events(session, limit=500):
        if allowed is not None and event.project_id not in allowed:
            continue
        events.append(event)
    events, pagination = _paginate(events, page=page, per_page=per_page)
    return _render_collection(
        request,
        "audit",
        audit_events=events,
        pagination=pagination,
        project_names=project_names,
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
    nuclei_templates: list[str] = Form(default=[]),
    nuclei_tags: list[str] = Form(default=[]),
    nuclei_severity: list[str] = Form(default=[]),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> Response:
    try:
        parameters_payload = _parse_json_object(parameters, "parameters")
        if method.strip().lower() == "nuclei":
            ui_filters: dict[str, list[str]] = {}
            selected_templates = [item.strip() for item in nuclei_templates if item.strip()]
            selected_tags = [item.strip() for item in nuclei_tags if item.strip()]
            selected_severities = [
                item.strip() for item in nuclei_severity if item.strip()
            ]
            if selected_templates:
                ui_filters["templates"] = selected_templates
            if selected_tags:
                ui_filters["tags"] = selected_tags
            if selected_severities:
                ui_filters["severity"] = selected_severities
            if ui_filters:
                conflicts = sorted(set(ui_filters) & set(parameters_payload))
                if conflicts:
                    raise ValidationError(
                        "Specify Nuclei filters via the form or parameters JSON, not both: "
                        f"{conflicts}",
                        code="invalid_parameters",
                    )
                parameters_payload = {**parameters_payload, **ui_filters}
        gateway.submit_tool_job(
            session,
            settings=settings,
            actor_id=actor_id,
            project_id=project_id,
            method=method,
            target=target,
            port=_parse_optional_port(port, "port"),
            protocol=protocol.strip().lower() or None,
            parameters=parameters_payload,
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
    next_url: str = "",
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
    fallback = f"/projects/{approval.job.project_id}"
    return RedirectResponse(url=_safe_next(next_url, fallback), status_code=303)


@router.post("/ui/approvals/{approval_id}/approve")
def ui_approve_approval(
    approval_id: str,
    request: Request,
    reason: str = Form(default=""),
    next: str = Form(default=""),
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
        next_url=next,
    )


@router.post("/ui/approvals/{approval_id}/deny")
def ui_deny_approval(
    approval_id: str,
    request: Request,
    reason: str = Form(default=""),
    next: str = Form(default=""),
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
        next_url=next,
    )


@router.post("/ui/research/{research_item_id}/validation")
def ui_validate_research(
    research_item_id: str,
    request: Request,
    validation_status: str = Form(...),
    note: str = Form(default=""),
    next: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        item = research_service.update_research_validation(
            session,
            actor_id=actor_id,
            research_item_id=research_item_id,
            validation_status=validation_status,
            note=note.strip() or None,
        )
    except BroskiError as exc:
        try:
            return _render_research_detail(
                request,
                session,
                research_item_id,
                error=exc.message,
                status_code=exc.status_code,
            )
        except BroskiError:
            return _render_projects(
                request, session, error=exc.message, status_code=exc.status_code
            )
    fallback = f"/research/{item.id}"
    return RedirectResponse(url=_safe_next(next, fallback), status_code=303)


@router.post("/ui/findings/bulk-validation")
def ui_bulk_validate_findings(
    request: Request,
    finding_ids: list[str] = Form(default=[]),
    validation_status: str = Form(...),
    note: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    auth = getattr(request.state, "auth", None)
    allowed = acl.accessible_project_ids(session, auth)
    try:
        for finding_id in finding_ids:
            finding = findings_service.get_finding(session, finding_id)
            if allowed is not None and finding.project_id not in allowed:
                raise BroskiError(
                    "No access to this project",
                    code="project_forbidden",
                    status_code=403,
                )
            findings_service.update_finding_validation(
                session,
                actor_id=actor_id,
                finding_id=finding_id,
                validation_status=validation_status,
                note=note.strip() or None,
            )
    except BroskiError as exc:
        return _render_collection(
            request,
            "findings",
            findings=[],
            pagination={},
            project_names={},
            error=exc.message,
        )
    return RedirectResponse(url="/findings", status_code=303)


@router.post("/ui/findings/{finding_id}/validation")
def ui_validate_finding(
    finding_id: str,
    request: Request,
    validation_status: str = Form(...),
    note: str = Form(default=""),
    next: str = Form(default=""),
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
            if next.startswith(f"/findings/{finding_id}"):
                return _render_finding_detail(
                    request,
                    session,
                    finding_id,
                    error=exc.message,
                    status_code=exc.status_code,
                )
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
    fallback = f"/projects/{finding.project_id}"
    return RedirectResponse(url=_safe_next(next, fallback), status_code=303)


@router.post("/ui/evidence/bulk-validation")
def ui_bulk_validate_evidence(
    request: Request,
    evidence_ids: list[str] = Form(default=[]),
    validation_status: str = Form(...),
    note: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    auth = getattr(request.state, "auth", None)
    allowed = acl.accessible_project_ids(session, auth)
    try:
        for evidence_id in evidence_ids:
            evidence = session.get(Evidence, evidence_id)
            if evidence is None:
                continue
            if allowed is not None and evidence.project_id not in allowed:
                raise BroskiError(
                    "No access to this project",
                    code="project_forbidden",
                    status_code=403,
                )
            findings_service.update_evidence_validation(
                session,
                actor_id=actor_id,
                evidence_id=evidence_id,
                validation_status=validation_status,
                note=note.strip() or None,
            )
    except BroskiError as exc:
        return _render_collection(
            request,
            "evidence",
            evidences=[],
            pagination={},
            project_names={},
            error=exc.message,
        )
    return RedirectResponse(url="/evidence", status_code=303)


@router.post("/ui/evidence/{evidence_id}/validation")
def ui_validate_evidence(
    evidence_id: str,
    request: Request,
    validation_status: str = Form(...),
    note: str = Form(default=""),
    next: str = Form(default=""),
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
    fallback = f"/projects/{evidence.project_id}"
    return RedirectResponse(url=_safe_next(next, fallback), status_code=303)


@router.post("/ui/projects/{project_id}/recon/run")
def ui_run_autonomous_recon(
    project_id: str,
    request: Request,
    objective: str = Form(default=""),
    max_tasks: str = Form(default="8"),
    allow_recon_loop: str | None = Form(default=None),
    background: str | None = Form(default=None),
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
        plan = create_assessment_plan(
            session,
            settings=settings,
            project_id=project_id,
            actor_id=actor_id,
            objective=objective.strip()
            or "Perform autonomous reconnaissance using passive recon agents and "
            "bounded active discovery, then correlate gaps and draft a report.",
            max_tasks=max_tasks_value,
            allow_recon_loop=allow_recon_loop == "true",
            background=background != "false",
            orchestration_mode="autonomous",
            provider=provider,
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request,
            session,
            project_id,
            error=_error_message(exc),
            status_code=_status_code(exc),
        )
    return RedirectResponse(url=f"/plans/{plan.id}", status_code=303)


@router.post("/ui/projects/{project_id}/recon/analyze")
def ui_run_recon_analysis(
    project_id: str,
    request: Request,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> Response:
    try:
        run_recon_analysis_suite(
            session,
            settings=settings,
            project_id=project_id,
            actor_id=actor_id,
            provider=provider,
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request,
            session,
            project_id,
            error=_error_message(exc),
            status_code=_status_code(exc),
        )
    return RedirectResponse(url=f"/projects/{project_id}#recon", status_code=303)


@router.post("/ui/projects/{project_id}/validation/run")
def ui_run_validation(
    project_id: str,
    request: Request,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> Response:
    try:
        run_validation_analysis_suite(
            session,
            settings=settings,
            project_id=project_id,
            actor_id=actor_id,
            provider=provider,
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request,
            session,
            project_id,
            error=_error_message(exc),
            status_code=_status_code(exc),
        )
    return RedirectResponse(url=f"/projects/{project_id}#validation", status_code=303)


@router.post("/ui/projects/{project_id}/research/run")
def ui_run_research(
    project_id: str,
    request: Request,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> Response:
    try:
        run_research_analysis_suite(
            session,
            settings=settings,
            project_id=project_id,
            actor_id=actor_id,
            provider=provider,
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request,
            session,
            project_id,
            error=_error_message(exc),
            status_code=_status_code(exc),
        )
    return RedirectResponse(url=f"/projects/{project_id}#research", status_code=303)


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
    orchestration_mode: str = Form(default="standard"),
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
            orchestration_mode=orchestration_mode
            if orchestration_mode in ("standard", "autonomous")
            else "standard",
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
