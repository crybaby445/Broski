"""Minimal server-rendered web UI for projects, authorization, and scope."""

from __future__ import annotations

import json
import math
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from broski.agents.capability_supervisor import (
    CAPABILITY_SUPERVISOR_DEFAULT_LIMITS,
    create_goal_campaign,
    drive_capability_supervisor_session,
    resume_goal_campaign,
)
from broski.agents.loop import resume_recon_loop, run_recon_loop
from broski.agents.master import create_assessment_plan, resume_assessment_plan
from broski.agents.orchestrator import run_project_analysis
from broski.agents.providers import LLMProvider
from broski.agents.recon_specialists import run_recon_analysis_suite
from broski.agents.research_specialists import run_research_analysis_suite
from broski.agents.runtime import resume_agent_session
from broski.agents.skills import list_skill_summaries
from broski.agents.validation_specialists import run_validation_analysis_suite
from broski.api.deps import get_actor_id, get_llm_provider, get_session, get_settings
from broski.core.config import Settings
from broski.core.errors import BroskiError, ValidationError
from broski.db.models import (
    ApprovalRequest,
    Assessment,
    AssessmentPlan,
    Evidence,
    ExploitationRequest,
    Finding,
    Report,
    ResearchItem,
    ValidationRecord,
)
from broski.domain import acl
from broski.domain import agent_campaigns as agent_campaigns_service
from broski.domain import assessments as assessments_service
from broski.domain import evidence as evidence_service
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
from broski.domain import users as users_service
from broski.domain import validation as validation_service
from broski.domain.agent_trace import (
    campaign_audit_events,
    campaign_budget_trace,
    campaign_trace,
    provenance_graph,
)
from broski.domain.audit import list_audit_events, record_audit_event
from broski.domain.exploit_catalog import catalog_snapshot
from broski.domain.llm_budget import (
    AssessmentBudgetProvider,
    ledger_for_assessment,
    save_assessment_budget_usage,
)
from broski.domain.nuclei_templates import discover_nuclei_templates
from broski.domain.policy import TOOL_SPECS
from broski.domain.scope import ScopeError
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
        "Evidence-based confirmation and refutation of research items across accessible projects.",
    ),
    "exploitation": (
        "Exploitation approvals",
        "Catalog PoC exploitation of confirmed validation records: copilot mode "
        "waits for approval, auto mode runs unattended within scope/policy gates.",
    ),
    "audit": (
        "Audit log",
        "Append-only audit trail for projects you can access.",
    ),
    "campaigns": (
        "Agent campaigns",
        "Goal-driven supervisor campaigns, budgets, approvals, and provenance.",
    ),
}


def _accessible_projects(session: Session, request: Request) -> list[Any]:
    auth = getattr(request.state, "auth", None)
    return acl.filter_accessible_projects(session, project_service.list_projects(session), auth)


def _paginate(items: list[Any], *, page: int, per_page: int) -> tuple[list[Any], dict[str, Any]]:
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


def _phase_redirect(request: Request, project_id: str, anchor: str) -> RedirectResponse:
    assessment_id = request.query_params.get("assessment_id")
    if assessment_id:
        return RedirectResponse(url=f"/assessments/{assessment_id}", status_code=303)
    return RedirectResponse(url=f"/projects/{project_id}#{anchor}", status_code=303)


def _render_collection(
    request: Request,
    page_key: str,
    *,
    status_code: int = 200,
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
        status_code=status_code,
    )


def _render_projects(
    request: Request,
    session: Session,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    auth = getattr(request.state, "auth", None)
    projects = acl.filter_accessible_projects(session, project_service.list_projects(session), auth)
    allowed = acl.accessible_project_ids(session, auth)
    assessments = list(
        session.scalars(
            select(Assessment).order_by(Assessment.created_at.desc(), Assessment.run_number.desc())
        )
    )
    if allowed is not None:
        assessments = [item for item in assessments if item.project_id in allowed]
    latest_by_project: dict[str, Any] = {}
    counts_by_project: dict[str, int] = {}
    for item in assessments:
        counts_by_project[item.project_id] = counts_by_project.get(item.project_id, 0) + 1
        latest_by_project.setdefault(item.project_id, item)
    project_rows = [
        {
            "project": project,
            "latest": latest_by_project.get(project.id),
            "assessment_count": counts_by_project.get(project.id, 0),
            "scope_summary": _scope_summary(project),
        }
        for project in projects
    ]
    return templates.TemplateResponse(
        request,
        "projects.html",
        {
            "projects": projects,
            "project_rows": project_rows,
            "error": error,
            "methods": _METHOD_OPTIONS,
        },
        status_code=status_code,
    )


def _scope_summary(project: Any) -> str:
    if not project.scope_rules:
        return "No scope rules"
    allow_rules = [rule for rule in project.scope_rules if rule.action == "allow"]
    exclude_count = len(project.scope_rules) - len(allow_rules)
    parts: list[str] = []
    for rule in allow_rules[:2]:
        ports = ",".join(str(port) for port in rule.ports) if rule.ports else "any port"
        parts.append(f"{rule.target_value} ({ports})")
    if len(allow_rules) > 2:
        parts.append(f"+{len(allow_rules) - 2} more")
    if exclude_count:
        parts.append(f"{exclude_count} excluded")
    return " · ".join(parts) or "No allow rule"


def _render_project_new(
    request: Request,
    session: Session,
    *,
    error: str | None = None,
    status_code: int = 200,
    form_values: dict[str, Any] | None = None,
) -> Response:
    return templates.TemplateResponse(
        request,
        "project_new.html",
        {
            "methods": _METHOD_OPTIONS,
            "values": form_values or {},
            "error": error,
        },
        status_code=status_code,
    )


def _render_dashboard(
    request: Request,
    session: Session,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    auth = getattr(request.state, "auth", None)
    projects = acl.filter_accessible_projects(session, project_service.list_projects(session), auth)
    allowed = acl.accessible_project_ids(session, auth)
    assessments = list(
        session.scalars(
            select(Assessment).order_by(Assessment.created_at.desc(), Assessment.run_number.desc())
        )
    )
    if allowed is not None:
        assessments = [item for item in assessments if item.project_id in allowed]
    latest_by_project: dict[str, Any] = {}
    for item in assessments:
        latest_by_project.setdefault(item.project_id, item)
    project_names = {project.id: project.name for project in projects}

    def _count(model: Any, *conditions: Any) -> int:
        stmt = select(func.count()).select_from(model)
        if allowed is not None:
            stmt = stmt.where(model.project_id.in_(allowed))
        for condition in conditions:
            stmt = stmt.where(condition)
        return int(session.scalar(stmt) or 0)

    stats = {
        "projects": len(projects),
        "assessments": len(assessments),
        "findings": _count(Finding),
        "evidence": _count(Evidence),
        "pending_approvals": _count(ApprovalRequest, ApprovalRequest.status == "pending"),
        "active": len(
            [
                item
                for item in assessments
                if item.status in ("queued", "running", "awaiting_approval", "draft")
            ]
        ),
    }
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "projects": projects,
            "assessments": assessments[:12],
            "latest_by_project": latest_by_project,
            "project_names": project_names,
            "stats": stats,
            "error": error,
        },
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
    catalog = discover_nuclei_templates(resolve_repo_path(settings.tools.nuclei_templates_dir))
    return {
        "nuclei_templates": catalog.templates,
        "nuclei_tags": sorted({tag for template in catalog.templates for tag in template.tags}),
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
    with assessments_service.use_latest_assessment(session, project_id) as current_assessment:
        return _render_project_detail_inner(
            request,
            session,
            project,
            current_assessment,
            error=error,
            status_code=status_code,
            loop_notice=loop_notice,
        )


def _render_project_detail_inner(
    request: Request,
    session: Session,
    project: Any,
    current_assessment: Any,
    *,
    error: str | None = None,
    status_code: int = 200,
    loop_notice: dict[str, str] | None = None,
) -> Response:
    project_id = project.id
    audit_events = list_audit_events(session, project_id=project_id, limit=100)
    assessments = assessments_service.list_assessments(session, project_id=project_id)
    assets = inventory_service.list_assets(session, project_id=project_id)
    services = inventory_service.list_services(session, project_id=project_id)
    jobs = job_service.list_jobs(session, project_id=project_id)
    approvals = job_service.list_approvals(session, project_id=project_id)
    findings = findings_service.list_findings(session, project_id=project_id)
    evidences = evidence_service.list_evidence(session, project_id=project_id)
    reports = reports_service.list_reports(session, project_id=project_id)
    loop_runs = loops_service.list_loop_runs(session, project_id=project_id)
    plans = plans_service.list_plans(session, project_id=project_id)
    agent_campaigns = agent_campaigns_service.list_campaigns(session, project_id=project_id)
    members = acl.list_project_members(session, project_id)
    recon_endpoints = recon_service.list_endpoints(session, project_id=project_id)
    recon_coverage = recon_service.list_coverage(session, project_id=project_id)
    recon_leads = recon_service.list_leads(session, project_id=project_id)
    recon_gaps = recon_service.derive_recon_gaps(session, project)
    from broski.domain import target_requests as target_requests_service

    target_requests = target_requests_service.list_target_requests(session, project_id=project_id)
    research_snapshot = research_service.research_snapshot(session, project)
    research_items = research_service.list_research_items(session, project_id=project_id)
    validation_snapshot = validation_service.validation_snapshot(session, project)
    validation_records = validation_service.list_validation_records(session, project_id=project_id)
    research_title_by_id = {item.id: item.title for item in research_items}
    validation_by_research = {record.research_item_id: record for record in validation_records}
    confirmed_validation_records = [
        record for record in validation_records if record.verdict == "confirmed"
    ]
    exploitation_requests = exploitation_service.list_exploitation_requests(
        session, project_id=project_id
    )
    exploitation_snapshot = exploitation_service.exploitation_snapshot(session, project)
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
            "current_assessment": current_assessment,
            "assessments": assessments,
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
            "agent_campaigns": agent_campaigns,
            "members": members,
            "recon_endpoints": recon_endpoints,
            "recon_coverage": recon_coverage,
            "recon_leads": recon_leads,
            "recon_gaps": recon_gaps,
            "target_requests": target_requests,
            "research_snapshot": research_snapshot,
            "research_items": research_items,
            "research_gaps": research_snapshot.get("gaps", []),
            "validation_snapshot": validation_snapshot,
            "validation_records": validation_records,
            "validation_by_research": validation_by_research,
            "confirmed_validation_records": confirmed_validation_records,
            "exploitation_requests": exploitation_requests,
            "exploitation_snapshot": exploitation_snapshot,
            "exploit_catalog": catalog_snapshot(),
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


def _session_tree(sessions: list[dict[str, Any]]) -> list[tuple[dict[str, Any], int]]:
    by_id = {session["id"]: session for session in sessions}
    children: dict[str, list[dict[str, Any]]] = {}
    roots: list[dict[str, Any]] = []
    for session in sessions:
        parent_id = session.get("parent_session_id")
        if isinstance(parent_id, str) and parent_id in by_id:
            children.setdefault(parent_id, []).append(session)
        else:
            roots.append(session)

    def sort_key(item: dict[str, Any]) -> str:
        return str(item.get("created_at") or "")

    ordered: list[tuple[dict[str, Any], int]] = []

    def visit(session: dict[str, Any], depth: int) -> None:
        ordered.append((session, depth))
        for child in sorted(children.get(session["id"], []), key=sort_key):
            visit(child, depth + 1)

    for root in sorted(roots, key=sort_key):
        visit(root, 0)
    return ordered


def _render_campaign_detail(
    request: Request,
    session: Session,
    campaign_id: str,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    campaign = agent_campaigns_service.get_campaign(session, campaign_id)
    project = project_service.get_project(session, campaign.project_id)
    trace = campaign_trace(session, campaign_id)
    budgets = campaign_budget_trace(session, campaign_id)
    graph = provenance_graph(trace)
    audit_events = campaign_audit_events(session, campaign_id, limit=100)
    sessions_tree = _session_tree(trace["sessions"])
    return templates.TemplateResponse(
        request,
        "campaign_detail.html",
        {
            "campaign": campaign,
            "campaign_snapshot": trace["campaign"],
            "project": project,
            "trace": trace,
            "budget_trace": budgets,
            "graph": graph,
            "audit_events": audit_events,
            "sessions_tree": sessions_tree,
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
        for item in evidence_service.list_evidence(session, project_id=finding.project_id)
    }
    linked_evidence = [
        evidence_by_id[evidence_id]
        for evidence_id in finding.evidence_ids
        if evidence_id in evidence_by_id
    ]
    missing_evidence_ids = [
        evidence_id for evidence_id in finding.evidence_ids if evidence_id not in evidence_by_id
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
        for evidence in evidence_service.list_evidence(session, project_id=item.project_id)
    }
    finding_by_id = {
        finding.id: finding
        for finding in findings_service.list_findings(session, project_id=item.project_id)
    }
    linked_evidence = [
        evidence_by_id[evidence_id]
        for evidence_id in item.evidence_ids
        if evidence_id in evidence_by_id
    ]
    linked_findings = [
        finding_by_id[finding_id] for finding_id in item.finding_ids if finding_id in finding_by_id
    ]
    missing_evidence_ids = [
        evidence_id for evidence_id in item.evidence_ids if evidence_id not in evidence_by_id
    ]
    missing_finding_ids = [
        finding_id for finding_id in item.finding_ids if finding_id not in finding_by_id
    ]
    validation_record = validation_service.get_validation_record_for_item(
        session, project_id=item.project_id, research_item_id=item.id
    )
    exploitation_requests = [
        request_row
        for request_row in exploitation_service.list_exploitation_requests(
            session, project_id=item.project_id
        )
        if request_row.research_item_id == item.id
    ]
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
            "exploitation_requests": exploitation_requests,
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
        for evidence in evidence_service.list_evidence(session, project_id=record.project_id)
    }
    finding_by_id = {
        finding.id: finding
        for finding in findings_service.list_findings(session, project_id=record.project_id)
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
    exploitation_requests = [
        request_row
        for request_row in exploitation_service.list_exploitation_requests(
            session, project_id=record.project_id
        )
        if request_row.validation_record_id == record.id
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
            "exploitation_requests": exploitation_requests,
            "error": error,
        },
        status_code=status_code,
    )


def _render_exploitation_detail(
    request: Request,
    session: Session,
    request_id: str,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    exploitation_request = exploitation_service.get_exploitation_request(session, request_id)
    project = project_service.get_project(session, exploitation_request.project_id)
    validation_record = validation_service.get_validation_record(
        session, exploitation_request.validation_record_id
    )
    research_item = research_service.get_research_item(
        session, exploitation_request.research_item_id
    )
    job = None
    if exploitation_request.job_id:
        job = job_service.get_job(session, exploitation_request.job_id)
    evidence_rows = [
        evidence_service.get_evidence(session, evidence_id)
        for evidence_id in (exploitation_request.evidence_ids or [])
    ]
    return templates.TemplateResponse(
        request,
        "exploitation_detail.html",
        {
            "exploitation_request": exploitation_request,
            "project": project,
            "validation_record": validation_record,
            "research_item": research_item,
            "job": job,
            "evidence_rows": evidence_rows,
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
            "evidences": sorted(job.evidences, key=lambda item: item.created_at, reverse=True),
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


def _render_findings_page(
    request: Request,
    session: Session,
    *,
    page: int = 1,
    per_page: int = 50,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    projects = _accessible_projects(session, request)
    project_names = {project.id: project.name for project in projects}
    findings: list[Any] = []
    for project in projects:
        findings.extend(findings_service.list_findings(session, project_id=project.id))
    findings.sort(key=lambda item: item.created_at, reverse=True)
    findings, pagination = _paginate(findings, page=page, per_page=per_page)
    return _render_collection(
        request,
        "findings",
        findings=findings,
        pagination=pagination,
        project_names=project_names,
        error=error,
        status_code=status_code,
    )


@router.get("/findings", response_class=HTMLResponse)
def ui_findings(
    request: Request,
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=50, ge=1, le=200),
    session: Session = Depends(get_session),
) -> Response:
    return _render_findings_page(request, session, page=page, per_page=per_page)


@router.get("/findings/{finding_id}", response_class=HTMLResponse)
def ui_finding_detail(
    finding_id: str,
    request: Request,
    session: Session = Depends(get_session),
) -> Response:
    try:
        return _render_finding_detail(request, session, finding_id)
    except BroskiError as exc:
        return _render_projects(request, session, error=exc.message, status_code=exc.status_code)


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
        research_items.extend(research_service.list_research_items(session, project_id=project.id))
    research_items.sort(key=lambda item: item.first_seen, reverse=True)
    research_items, pagination = _paginate(research_items, page=page, per_page=per_page)
    validation_by_research = {
        record.research_item_id: record
        for project in projects
        for record in validation_service.list_validation_records(session, project_id=project.id)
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
        return _render_projects(request, session, error=exc.message, status_code=exc.status_code)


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
        for item in research_service.list_research_items(session, project_id=project.id):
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
        return _render_projects(request, session, error=exc.message, status_code=exc.status_code)


@router.get("/exploitation", response_class=HTMLResponse)
def ui_exploitation(
    request: Request,
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=50, ge=1, le=200),
    session: Session = Depends(get_session),
) -> Response:
    projects = _accessible_projects(session, request)
    project_names = {project.id: project.name for project in projects}
    allowed_ids = set(project_names)
    exploitation_requests = [
        item
        for item in exploitation_service.list_exploitation_requests(session)
        if item.project_id in allowed_ids
    ]
    exploitation_requests, pagination = _paginate(
        exploitation_requests, page=page, per_page=per_page
    )
    research_titles = {
        item.id: item.title
        for project in projects
        for item in research_service.list_research_items(session, project_id=project.id)
    }
    return _render_collection(
        request,
        "exploitation",
        exploitation_requests=exploitation_requests,
        pagination=pagination,
        project_names=project_names,
        research_titles=research_titles,
    )


@router.get("/exploitation/{request_id}", response_class=HTMLResponse)
def ui_exploitation_detail(
    request_id: str,
    request: Request,
    session: Session = Depends(get_session),
) -> Response:
    try:
        return _render_exploitation_detail(request, session, request_id)
    except BroskiError as exc:
        return _render_projects(request, session, error=exc.message, status_code=exc.status_code)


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
        services.extend(inventory_service.list_services(session, project_id=project.id))
    assets, assets_pagination = _paginate(assets, page=page, per_page=per_page)
    services, services_pagination = _paginate(services, page=services_page, per_page=per_page)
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
        item for item in evidence_service.list_evidence(session) if item.project_id in allowed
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
        return _render_evidence_detail(request, session, evidence_id, settings=settings)
    except BroskiError as exc:
        return _render_projects(request, session, error=exc.message, status_code=exc.status_code)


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
        "application/json" if evidence.filename.endswith(".json") else "text/plain; charset=utf-8"
    )
    return Response(
        content=path.read_bytes(),
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{evidence.filename}"'},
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
    jobs = [item for item in job_service.list_jobs(session) if item.project_id in allowed]
    approvals = [item for item in job_service.list_approvals(session) if item.project_id in allowed]
    jobs, jobs_pagination = _paginate(jobs, page=page, per_page=per_page)
    approvals, approvals_pagination = _paginate(approvals, page=approvals_page, per_page=per_page)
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
        return _render_projects(request, session, error=exc.message, status_code=exc.status_code)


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


@router.get("/campaigns", response_class=HTMLResponse)
def ui_campaigns(
    request: Request,
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=50, ge=1, le=200),
    session: Session = Depends(get_session),
) -> Response:
    projects = _accessible_projects(session, request)
    project_names = {project.id: project.name for project in projects}
    campaigns: list[dict[str, Any]] = []
    for project in projects:
        campaigns.extend(
            agent_campaigns_service.campaign_snapshot(campaign)
            for campaign in agent_campaigns_service.list_campaigns(session, project_id=project.id)
        )
    campaigns.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
    campaigns, pagination = _paginate(campaigns, page=page, per_page=per_page)
    return _render_collection(
        request,
        "campaigns",
        campaigns=campaigns,
        pagination=pagination,
        project_names=project_names,
    )


@router.get("/campaigns/{campaign_id}", response_class=HTMLResponse)
def ui_campaign_detail(
    campaign_id: str,
    request: Request,
    session: Session = Depends(get_session),
) -> Response:
    try:
        return _render_campaign_detail(request, session, campaign_id)
    except BroskiError as exc:
        return _render_projects(request, session, error=exc.message, status_code=exc.status_code)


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
        loop_runs.extend(loops_service.list_loop_runs(session, project_id=project.id))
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
    return _render_dashboard(request, session)


@router.get("/projects", response_class=HTMLResponse)
def ui_projects(request: Request, session: Session = Depends(get_session)) -> Response:
    return _render_projects(request, session)


@router.get("/projects/new", response_class=HTMLResponse)
def ui_new_project(request: Request, session: Session = Depends(get_session)) -> Response:
    return _render_project_new(request, session)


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
async def ui_create_project(
    request: Request,
    name: str = Form(...),
    client: str = Form(default=""),
    description: str = Form(default=""),
    goal: str = Form(default=""),
    default_max_tasks: str = Form(default="12"),
    default_allow_recon_loop: str = Form(default="true"),
    default_orchestration_mode: str = Form(default="autonomous"),
    default_recon_approval_policy: str = Form(default="auto"),
    exploitation_mode: str = Form(default="copilot"),
    exploitation_mode_confirm: str | None = Form(default=None),
    authorizer: str = Form(default=""),
    authorized_targets: str = Form(default=""),
    target_url: str = Form(default=""),
    target_type: str = Form(default=""),
    target_value: str = Form(default=""),
    ports: str = Form(default=""),
    protocols: str = Form(default=""),
    methods: list[str] = Form(default=[]),
    method_mode: str = Form(default=""),
    max_rate_per_second: str = Form(default=""),
    max_concurrency: str = Form(default=""),
    exclude_target_type: list[str] = Form(default=[]),
    exclude_target_value: list[str] = Form(default=[]),
    exclude_ports: list[str] = Form(default=[]),
    exclude_protocols: list[str] = Form(default=[]),
    action: str = Form(default="save"),
    confirm: str | None = Form(default=None),
    background: str = Form(default="true"),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> Response:
    form_values: dict[str, Any] = {
        "name": name,
        "client": client,
        "description": description,
        "goal": goal,
        "default_max_tasks": default_max_tasks,
        "default_allow_recon_loop": default_allow_recon_loop,
        "default_orchestration_mode": default_orchestration_mode,
        "default_recon_approval_policy": default_recon_approval_policy,
        "exploitation_mode": exploitation_mode,
        "exploitation_mode_confirm": exploitation_mode_confirm,
        "authorizer": authorizer,
        "authorized_targets": authorized_targets,
        "target_url": target_url,
        "target_type": target_type,
        "target_value": target_value,
        "ports": ports,
        "protocols": protocols,
        "methods": list(methods),
        "method_mode": method_mode,
        "max_rate_per_second": max_rate_per_second,
        "max_concurrency": max_concurrency,
        "exclude_rules": [],
        "confirm": confirm,
        "background": background,
    }
    try:
        if not goal.strip():
            raise ValidationError(
                "Goal is required — describe what this assessment must achieve.",
                code="invalid_goal",
            )
        try:
            max_tasks_value = int(default_max_tasks.strip())
        except ValueError as exc:
            raise ValidationError(
                "default_max_tasks must be an integer",
                code="invalid_project_defaults",
            ) from exc
        derived: dict[str, Any] = {}
        if target_url.strip():
            derived = project_service.derive_target_url_fields(target_url)
        authorized_values = _split_list(authorized_targets)
        if not authorized_values:
            authorized_values = list(derived.get("authorized_targets") or [])
        resolved_target_type = target_type.strip() or str(derived.get("target_type") or "")
        resolved_target_value = target_value.strip() or str(derived.get("target_value") or "")
        parsed_ports = _parse_int_list(ports, "ports")
        if parsed_ports is None:
            parsed_ports = derived.get("ports")
        parsed_protocols = _split_list(protocols)
        if not parsed_protocols:
            parsed_protocols = list(derived.get("protocols") or [])
        parsed_rate = _parse_optional_float(max_rate_per_second, "max_rate_per_second")
        parsed_concurrency = _parse_optional_int(max_concurrency, "max_concurrency")
        methods_list = list(methods)
        mode = method_mode.strip().lower()
        if mode == "all":
            methods_to_use: list[str] = []
        elif mode == "restrict":
            if not methods_list:
                raise ValidationError(
                    "Select at least one method when restricting methods.",
                    code="invalid_methods",
                )
            methods_to_use = methods_list
        else:
            methods_to_use = methods_list
        exclude_rows: list[dict[str, Any]] = []
        exclude_count = max(
            len(exclude_target_type),
            len(exclude_target_value),
            len(exclude_ports),
            len(exclude_protocols),
        )
        for index in range(exclude_count):
            etype = (exclude_target_type[index] if index < len(exclude_target_type) else "").strip()
            evalue = (
                exclude_target_value[index] if index < len(exclude_target_value) else ""
            ).strip()
            eports = (exclude_ports[index] if index < len(exclude_ports) else "").strip()
            eprotos = (exclude_protocols[index] if index < len(exclude_protocols) else "").strip()
            if not any([etype, evalue, eports, eprotos]):
                continue
            if not etype or not evalue:
                raise ValidationError(
                    "Each exclusion row requires both target type and value.",
                    code="invalid_scope_rule",
                )
            parsed_exclude_ports = _parse_int_list(eports, "exclude_ports") or []
            parsed_exclude_protocols = _split_list(eprotos)
            exclude_rows.append(
                {
                    "target_type": etype,
                    "target_value": evalue,
                    "ports": eports,
                    "protocols": eprotos,
                    "parsed_ports": parsed_exclude_ports,
                    "parsed_protocols": parsed_exclude_protocols,
                }
            )
        for row in exclude_rows:
            if (
                row["target_type"] == resolved_target_type
                and row["target_value"] == resolved_target_value
            ):
                ports_block = not row["parsed_ports"] or (
                    bool(parsed_ports) and set(parsed_ports or []) <= set(row["parsed_ports"])
                )
                protocols_block = not row["parsed_protocols"] or (
                    bool(parsed_protocols)
                    and {item.lower() for item in (parsed_protocols or [])}
                    <= {item.lower() for item in row["parsed_protocols"]}
                )
                if (not row["parsed_ports"] or ports_block) and (
                    not row["parsed_protocols"] or protocols_block
                ):
                    raise ValidationError(
                        "An exclusion matches the entire allow scope and would block all testing.",
                        code="exclusion_blocks_scope",
                    )
        form_values["exclude_rules"] = [
            {
                "target_type": row["target_type"],
                "target_value": row["target_value"],
                "ports": row["ports"],
                "protocols": row["protocols"],
            }
            for row in exclude_rows
        ]
        has_auth_inputs = any([authorizer.strip(), *authorized_values])
        has_scope_inputs = bool(
            resolved_target_type
            or resolved_target_value
            or parsed_ports
            or parsed_protocols
            or methods_to_use
        )
        preflight = project_service.preflight_template_setup(
            authorizer=authorizer.strip() or None,
            authorized_targets=authorized_values,
            target_type=resolved_target_type or None,
            target_value=resolved_target_value or None,
            ports=parsed_ports,
            protocols=parsed_protocols or None,
            methods=methods_to_use or None,
            exploitation_mode=exploitation_mode.strip() or None,
            exploitation_mode_confirm=exploitation_mode_confirm == "true",
            default_max_tasks=max_tasks_value,
        )
        messages = [
            item["message"]
            for item in [*preflight.get("errors", []), *preflight.get("warnings", [])]
        ]
        if action == "start":
            if confirm != "true":
                raise ValidationError(
                    "Confirm the authorization and scope are accurate before starting.",
                    code="confirmation_required",
                )
            if not preflight.get("ready_to_start"):
                raise ValidationError(
                    "Preflight failed: " + "; ".join(messages),
                    code="project_preflight_failed",
                )
        elif preflight.get("errors"):
            raise ValidationError(
                "Preflight failed: " + "; ".join(messages),
                code="project_preflight_failed",
            )
        project = project_service.create_project(
            session,
            actor_id=actor_id,
            name=name,
            client=client or None,
            description=description.strip() or None,
            goal=goal.strip(),
            default_max_tasks=max_tasks_value,
            default_allow_recon_loop=default_allow_recon_loop.strip().lower() != "false",
            default_orchestration_mode=default_orchestration_mode.strip() or "autonomous",
            default_recon_approval_policy=(default_recon_approval_policy.strip() or "auto"),
        )
        if has_auth_inputs:
            project_service.set_authorization(
                session,
                actor_id=actor_id,
                project_id=project.id,
                authorizer=authorizer.strip(),
                approval_reference="",
                authorized_targets=authorized_values,
                confirm=True,
                exploitation_mode=exploitation_mode.strip() or "copilot",
                exploitation_mode_confirm=exploitation_mode_confirm == "true",
            )
        elif exploitation_mode.strip().lower() == "auto":
            project_service.set_exploitation_mode(
                session,
                actor_id=actor_id,
                project_id=project.id,
                mode="auto",
                confirm=exploitation_mode_confirm == "true",
                reason="Set during project template creation",
            )
        if has_scope_inputs:
            project_service.add_scope_rule(
                session,
                actor_id=actor_id,
                project_id=project.id,
                action="allow",
                target_type=resolved_target_type,
                target_value=resolved_target_value,
                ports=parsed_ports,
                protocols=parsed_protocols or None,
                methods=methods_to_use or None,
                max_rate_per_second=parsed_rate,
                max_concurrency=parsed_concurrency,
                confirm=True,
            )
        for row in exclude_rows:
            project_service.add_scope_rule(
                session,
                actor_id=actor_id,
                project_id=project.id,
                action="exclude",
                target_type=row["target_type"],
                target_value=row["target_value"],
                ports=row["parsed_ports"] or None,
                protocols=row["parsed_protocols"] or None,
                confirm=True,
            )
        if action == "start":
            with assessments_service.use_latest_assessment(
                session, project.id, actor_id=actor_id
            ) as assessment:
                create_assessment_plan(
                    session,
                    settings=settings,
                    project_id=project.id,
                    actor_id=actor_id,
                    objective=goal.strip(),
                    max_tasks=max_tasks_value,
                    allow_recon_loop=default_allow_recon_loop.strip().lower() != "false",
                    background=background.strip().lower() != "false",
                    orchestration_mode=default_orchestration_mode.strip() or "autonomous",
                    provider=provider,
                )
                return RedirectResponse(url=f"/assessments/{assessment.id}", status_code=303)
    except (BroskiError, ValueError, ScopeError) as exc:
        return _render_project_new(
            request,
            session,
            error=_error_message(exc),
            status_code=_status_code(exc),
            form_values=form_values,
        )
    return RedirectResponse(url=f"/projects/{project.id}", status_code=303)


@router.post("/ui/projects/{project_id}/name")
def ui_rename_project(
    project_id: str,
    request: Request,
    name: str = Form(...),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        project_service.update_project(
            session,
            actor_id=actor_id,
            project_id=project_id,
            changes={"name": name},
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request,
            session,
            project_id,
            error=_error_message(exc),
            status_code=_status_code(exc),
        )
    return RedirectResponse(url=f"/projects/{project_id}#project-settings", status_code=303)


@router.post("/ui/projects/{project_id}/template")
def ui_update_project_template(
    project_id: str,
    request: Request,
    description: str = Form(default=""),
    goal: str = Form(default=""),
    default_max_tasks: str = Form(default="12"),
    default_orchestration_mode: str = Form(default="autonomous"),
    default_recon_approval_policy: str = Form(default="auto"),
    default_allow_recon_loop: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        try:
            max_tasks_value = int(default_max_tasks.strip())
        except ValueError as exc:
            raise ValidationError(
                "default_max_tasks must be an integer",
                code="invalid_project_update",
            ) from exc
        project_service.update_project(
            session,
            actor_id=actor_id,
            project_id=project_id,
            changes={
                "description": description.strip() or None,
                "goal": goal.strip(),
                "default_max_tasks": max_tasks_value,
                "default_orchestration_mode": default_orchestration_mode.strip(),
                "default_recon_approval_policy": (default_recon_approval_policy.strip() or "auto"),
                "default_allow_recon_loop": default_allow_recon_loop == "true",
            },
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request,
            session,
            project_id,
            error=_error_message(exc),
            status_code=_status_code(exc),
        )
    return RedirectResponse(url=f"/projects/{project_id}#project-settings", status_code=303)


@router.post("/ui/projects/{project_id}/clone")
def ui_clone_project(
    project_id: str,
    request: Request,
    name: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        clone = project_service.clone_project(
            session,
            actor_id=actor_id,
            project_id=project_id,
            name=name.strip() or None,
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request,
            session,
            project_id,
            error=_error_message(exc),
            status_code=_status_code(exc),
        )
    return RedirectResponse(url=f"/projects/{clone.id}", status_code=303)


@router.post("/ui/projects/{project_id}/archive")
def ui_archive_project(
    project_id: str,
    request: Request,
    confirm: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        if confirm != "true":
            raise ValidationError(
                "Confirm archiving this project template.",
                code="confirmation_required",
            )
        project_service.update_project(
            session,
            actor_id=actor_id,
            project_id=project_id,
            changes={"status": "archived"},
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request,
            session,
            project_id,
            error=_error_message(exc),
            status_code=_status_code(exc),
        )
    return RedirectResponse(url=f"/projects/{project_id}#project-settings", status_code=303)


@router.post("/ui/projects/{project_id}/delete")
def ui_delete_project(
    project_id: str,
    request: Request,
    confirm: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        project_service.delete_project(
            session,
            actor_id=actor_id,
            project_id=project_id,
            confirm=confirm == "true",
        )
    except BroskiError as exc:
        try:
            return _render_project_detail(
                request,
                session,
                project_id,
                error=exc.message,
                status_code=exc.status_code,
            )
        except BroskiError:
            return _render_projects(
                request,
                session,
                error=exc.message,
                status_code=exc.status_code,
            )
    return RedirectResponse(url="/", status_code=303)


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
        return _render_project_detail(request, session, project_id, loop_notice=loop_notice)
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
    exploitation_mode: str = Form(default=""),
    exploitation_mode_confirm: str | None = Form(default=None),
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
            exploitation_mode=exploitation_mode.strip().lower() or None,
            exploitation_mode_confirm=exploitation_mode_confirm == "true",
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request, session, project_id, error=_error_message(exc), status_code=_status_code(exc)
        )
    return RedirectResponse(url=f"/projects/{project_id}", status_code=303)


@router.post("/ui/projects/{project_id}/target-requests/{request_id}/decision")
def ui_target_request_decision(
    project_id: str,
    request_id: str,
    request: Request,
    approve: str = Form(default=""),
    note: str = Form(default=""),
    session: Session = Depends(get_session),
) -> Response:
    from broski.domain import target_requests as target_requests_service

    actor_id = getattr(request.state, "actor_id", None) or "ui-operator"
    try:
        target_requests_service.decide_target_request(
            session,
            actor_id=actor_id,
            request_id=request_id,
            approve=approve.lower() in ("1", "true", "yes", "approve"),
            note=note,
        )
    except BroskiError as exc:
        return _render_project_detail(
            request, session, project_id, error=exc.message, status_code=exc.status_code
        )
    return RedirectResponse(url=f"/projects/{project_id}#target-requests", status_code=303)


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
            selected_severities = [item.strip() for item in nuclei_severity if item.strip()]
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
        return _render_projects(request, session, error=exc.message, status_code=exc.status_code)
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


@router.post("/ui/findings/bulk-delete")
def ui_bulk_delete_findings(
    request: Request,
    finding_ids: list[str] = Form(default=[]),
    confirm: str | None = Form(default=None),
    next: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    auth = getattr(request.state, "auth", None)
    allowed = acl.accessible_project_ids(session, auth)
    try:
        for finding_id in finding_ids:
            finding = session.get(Finding, finding_id)
            if finding is None:
                continue
            if allowed is not None and finding.project_id not in allowed:
                raise BroskiError(
                    "No access to this project",
                    code="project_forbidden",
                    status_code=403,
                )
        findings_service.delete_findings(
            session,
            actor_id=actor_id,
            finding_ids=finding_ids,
            confirm=confirm == "true",
        )
    except BroskiError as exc:
        return _render_findings_page(
            request,
            session,
            error=exc.message,
            status_code=exc.status_code,
        )
    return RedirectResponse(url=_safe_next(next, "/findings"), status_code=303)


@router.post("/ui/findings/{finding_id}/delete")
def ui_delete_finding(
    finding_id: str,
    request: Request,
    confirm: str | None = Form(default=None),
    next: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    existing = session.get(Finding, finding_id)
    project_id = existing.project_id if existing is not None else None
    try:
        findings_service.delete_finding(
            session,
            actor_id=actor_id,
            finding_id=finding_id,
            confirm=confirm == "true",
        )
    except BroskiError as exc:
        if existing is not None:
            if next.startswith(f"/findings/{finding_id}"):
                return _render_finding_detail(
                    request,
                    session,
                    finding_id,
                    error=exc.message,
                    status_code=exc.status_code,
                )
            if project_id is not None and next.startswith(f"/projects/{project_id}"):
                return _render_project_detail(
                    request,
                    session,
                    project_id,
                    error=exc.message,
                    status_code=exc.status_code,
                )
        return _render_findings_page(
            request,
            session,
            error=exc.message,
            status_code=exc.status_code,
        )
    fallback = (
        f"/projects/{project_id}#findings"
        if project_id is not None and next.startswith(f"/projects/{project_id}")
        else "/findings"
    )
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
        return _render_findings_page(
            request, session, error=exc.message, status_code=exc.status_code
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
        return _render_projects(request, session, error=exc.message, status_code=exc.status_code)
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
        return _render_projects(request, session, error=exc.message, status_code=exc.status_code)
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
        with assessments_service.use_runnable_assessment(session, project_id, actor_id=actor_id):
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
    return _phase_redirect(request, project_id, "recon")


@router.post("/ui/projects/{project_id}/exploitation/requests")
def ui_create_exploitation_request(
    project_id: str,
    request: Request,
    validation_record_id: str = Form(...),
    title: str = Form(...),
    action: str = Form(...),
    target: str = Form(default=""),
    port: str = Form(default=""),
    protocol: str = Form(default=""),
    parameters: str = Form(default=""),
    rationale: str = Form(default=""),
    expected_evidence: str = Form(default=""),
    rollback_plan: str = Form(default=""),
    stop_conditions: str = Form(default=""),
    custom_method: str = Form(default="GET"),
    custom_path: str = Form(default=""),
    custom_marker: str = Form(default=""),
    custom_headers: str = Form(default=""),
    custom_body: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> Response:
    try:
        request_parameters = _parse_json_object(parameters, "parameters")
        if action.strip().lower() == "custom-http-poc":
            request_parameters["payload"] = {
                "method": custom_method,
                "path": custom_path,
                "headers": _parse_json_object(custom_headers, "custom_headers"),
                "body": custom_body,
                "success_marker": custom_marker,
            }
        exploitation_request = exploitation_service.create_exploitation_request(
            session,
            settings=settings,
            actor_id=actor_id,
            project_id=project_id,
            validation_record_id=validation_record_id,
            title=title,
            action=action,
            target=target.strip() or None,
            port=_parse_optional_port(port, "port"),
            protocol=protocol.strip().lower() or None,
            parameters=request_parameters,
            rationale=rationale,
            expected_evidence=expected_evidence,
            rollback_plan=rollback_plan,
            stop_conditions=stop_conditions,
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request,
            session,
            project_id,
            error=_error_message(exc),
            status_code=_status_code(exc),
        )
    return RedirectResponse(url=f"/exploitation/{exploitation_request.id}", status_code=303)


def _decide_exploitation_ui(
    request: Request,
    session: Session,
    request_id: str,
    *,
    settings: Settings,
    approve: bool,
    confirm: bool,
    reason: str,
    actor_id: str,
    next_url: str,
) -> Response:
    try:
        exploitation_request = exploitation_service.decide_exploitation_request(
            session,
            settings=settings,
            actor_id=actor_id,
            request_id=request_id,
            approve=approve,
            confirm=confirm,
            reason=reason.strip() or None,
        )
    except BroskiError as exc:
        try:
            return _render_exploitation_detail(
                request,
                session,
                request_id,
                error=exc.message,
                status_code=exc.status_code,
            )
        except BroskiError:
            return _render_projects(
                request, session, error=exc.message, status_code=exc.status_code
            )
    fallback = f"/exploitation/{exploitation_request.id}"
    return RedirectResponse(url=_safe_next(next_url, fallback), status_code=303)


@router.post("/ui/exploitation/{request_id}/approve")
def ui_approve_exploitation(
    request_id: str,
    request: Request,
    confirm: str | None = Form(default=None),
    reason: str = Form(default=""),
    next: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> Response:
    return _decide_exploitation_ui(
        request,
        session,
        request_id,
        settings=settings,
        approve=True,
        confirm=confirm == "true",
        reason=reason,
        actor_id=actor_id,
        next_url=next,
    )


@router.post("/ui/exploitation/{request_id}/deny")
def ui_deny_exploitation(
    request_id: str,
    request: Request,
    reason: str = Form(default=""),
    next: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> Response:
    return _decide_exploitation_ui(
        request,
        session,
        request_id,
        settings=settings,
        approve=False,
        confirm=False,
        reason=reason,
        actor_id=actor_id,
        next_url=next,
    )


@router.post("/ui/exploitation/{request_id}/execute")
def ui_execute_exploitation(
    request_id: str,
    request: Request,
    next: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> Response:
    try:
        exploitation_request = exploitation_service.execute_exploitation_request(
            session,
            settings=settings,
            actor_id=actor_id,
            request_id=request_id,
        )
    except BroskiError as exc:
        try:
            return _render_exploitation_detail(
                request,
                session,
                request_id,
                error=exc.message,
                status_code=exc.status_code,
            )
        except BroskiError:
            return _render_projects(
                request, session, error=exc.message, status_code=exc.status_code
            )
    fallback = f"/exploitation/{exploitation_request.id}"
    return RedirectResponse(url=_safe_next(next, fallback), status_code=303)


@router.post("/ui/projects/{project_id}/exploitation/mode")
def ui_set_exploitation_mode(
    project_id: str,
    request: Request,
    mode: str = Form(...),
    confirm: str | None = Form(default=None),
    reason: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        project_service.set_exploitation_mode(
            session,
            actor_id=actor_id,
            project_id=project_id,
            mode=mode,
            confirm=confirm == "true",
            reason=reason.strip() or None,
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request,
            session,
            project_id,
            error=_error_message(exc),
            status_code=_status_code(exc),
        )
    return _phase_redirect(request, project_id, "exploitation")


@router.post("/ui/projects/{project_id}/exploitation/run")
def ui_run_exploitation(
    project_id: str,
    request: Request,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> Response:
    try:
        exploitation_service.run_exploitation_sweep(
            session,
            settings=settings,
            project_id=project_id,
            actor_id=actor_id,
        )
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request,
            session,
            project_id,
            error=_error_message(exc),
            status_code=_status_code(exc),
        )
    return _phase_redirect(request, project_id, "exploitation")


@router.post("/ui/exploitation/{request_id}/outcome")
def ui_exploitation_outcome(
    request_id: str,
    request: Request,
    outcome: str = Form(...),
    notes: str = Form(default=""),
    next: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        exploitation_request = exploitation_service.record_exploitation_outcome(
            session,
            actor_id=actor_id,
            request_id=request_id,
            outcome=outcome,
            notes=notes,
        )
    except BroskiError as exc:
        try:
            return _render_exploitation_detail(
                request,
                session,
                request_id,
                error=exc.message,
                status_code=exc.status_code,
            )
        except BroskiError:
            return _render_projects(
                request, session, error=exc.message, status_code=exc.status_code
            )
    fallback = f"/exploitation/{exploitation_request.id}"
    return RedirectResponse(url=_safe_next(next, fallback), status_code=303)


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
    return _phase_redirect(request, project_id, "validation")


@router.post("/ui/projects/{project_id}/research/run")
def ui_run_research(
    project_id: str,
    request: Request,
    assessment_id: str | None = None,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> Response:
    try:
        assessment = (
            assessments_service.get_assessment(session, assessment_id)
            if assessment_id
            else assessments_service.latest_assessment(session, project_id)
        )
        if assessment is not None and assessment.project_id != project_id:
            assessment = assessments_service.latest_assessment(session, project_id)
        runtime_provider: LLMProvider = provider
        ledger = None
        if assessment is not None:
            ledger = ledger_for_assessment(assessment, settings)
            runtime_provider = AssessmentBudgetProvider(provider, ledger, phase="research")
        run_research_analysis_suite(
            session,
            settings=settings,
            project_id=project_id,
            actor_id=actor_id,
            provider=runtime_provider,
        )
        if assessment is not None and ledger is not None:
            save_assessment_budget_usage(assessment, ledger)
            session.commit()
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request,
            session,
            project_id,
            error=_error_message(exc),
            status_code=_status_code(exc),
        )
    return _phase_redirect(request, project_id, "research")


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
    return RedirectResponse(url=f"/projects/{project_id}?{query}", status_code=303)


@router.get("/loops/{loop_run_id}", response_class=HTMLResponse)
def ui_loop_detail(
    loop_run_id: str,
    request: Request,
    session: Session = Depends(get_session),
) -> Response:
    try:
        return _render_loop_detail(request, session, loop_run_id)
    except BroskiError as exc:
        return _render_projects(request, session, error=exc.message, status_code=exc.status_code)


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
        loops_service.cancel_loop_run(session, loop_run_id=loop_run_id, actor_id=actor_id)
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
            _parse_datetime(scheduled_for, "scheduled_for") if scheduled_for.strip() else None
        )
        with assessments_service.use_runnable_assessment(session, project_id, actor_id=actor_id):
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
        return _render_projects(request, session, error=exc.message, status_code=exc.status_code)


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
        return _render_projects(request, session, error=exc.message, status_code=exc.status_code)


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


def _parse_optional_nonnegative_int(raw: str, field: str) -> int | None:
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        value = int(cleaned)
    except ValueError as exc:
        raise ValidationError(
            f"{field} must be a non-negative integer", code="invalid_agent_budget"
        ) from exc
    if value < 0:
        raise ValidationError(
            f"{field} must be a non-negative integer", code="invalid_agent_budget"
        )
    return value


@router.post("/ui/projects/{project_id}/agent-campaigns")
def ui_create_agent_campaign(
    project_id: str,
    request: Request,
    objective: str = Form(default=""),
    success_criteria: str = Form(default=""),
    max_turns: str = Form(default=""),
    max_child_agents: str = Form(default=""),
    max_delegation_depth: str = Form(default=""),
    max_concurrent_tasks: str = Form(default=""),
    start: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> Response:
    try:
        overrides: dict[str, int] = {}
        for field_name, raw_value in (
            ("max_turns", max_turns),
            ("max_child_agents", max_child_agents),
            ("max_delegation_depth", max_delegation_depth),
            ("max_concurrent_tasks", max_concurrent_tasks),
        ):
            parsed = _parse_optional_nonnegative_int(raw_value, field_name)
            if parsed is not None:
                overrides[field_name] = parsed
        budget = (
            CAPABILITY_SUPERVISOR_DEFAULT_LIMITS.model_copy(update=overrides) if overrides else None
        )
        campaign, supervisor = create_goal_campaign(
            session,
            project_id=project_id,
            actor_id=actor_id,
            objective=objective.strip()
            or "Run an opt-in goal-driven capability assessment campaign.",
            success_criteria=_split_list(success_criteria) or None,
            budget_limits=budget,
        )
        if start == "true":
            drive_capability_supervisor_session(
                session,
                settings=settings,
                campaign=campaign,
                agent_session=supervisor,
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
    return RedirectResponse(url=f"/projects/{project_id}#agent-campaigns", status_code=303)


@router.post("/ui/agent-campaigns/{campaign_id}/pause")
def ui_pause_agent_campaign(
    campaign_id: str,
    next: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    campaign = agent_campaigns_service.get_campaign(session, campaign_id)
    agent_campaigns_service.pause_agent_campaign(
        session, campaign_id=campaign_id, actor_id=actor_id
    )
    return RedirectResponse(
        url=_safe_next(next, f"/projects/{campaign.project_id}#agent-campaigns"),
        status_code=303,
    )


@router.post("/ui/agent-campaigns/{campaign_id}/cancel")
def ui_cancel_agent_campaign(
    campaign_id: str,
    next: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    campaign = agent_campaigns_service.get_campaign(session, campaign_id)
    agent_campaigns_service.cancel_agent_campaign(
        session, campaign_id=campaign_id, actor_id=actor_id
    )
    return RedirectResponse(
        url=_safe_next(next, f"/projects/{campaign.project_id}#agent-campaigns"),
        status_code=303,
    )


@router.post("/ui/agent-campaigns/{campaign_id}/acknowledge-review")
def ui_acknowledge_agent_campaign_review(
    campaign_id: str,
    next: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    campaign = agent_campaigns_service.get_campaign(session, campaign_id)
    agent_campaigns_service.acknowledge_campaign_review(
        session, campaign_id=campaign_id, actor_id=actor_id
    )
    return RedirectResponse(
        url=_safe_next(next, f"/projects/{campaign.project_id}#agent-campaigns"),
        status_code=303,
    )


@router.post("/ui/agent-campaigns/{campaign_id}/resume")
def ui_resume_agent_campaign(
    campaign_id: str,
    request: Request,
    next: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> Response:
    campaign = agent_campaigns_service.get_campaign(session, campaign_id)
    try:
        resume_goal_campaign(
            session,
            settings=settings,
            campaign_id=campaign_id,
            actor_id=actor_id,
            provider=provider,
        )
    except BroskiError as exc:
        if next and next.startswith("/campaigns/"):
            return _render_campaign_detail(
                request,
                session,
                campaign_id,
                error=_error_message(exc),
                status_code=_status_code(exc),
            )
        return _render_project_detail(
            request,
            session,
            campaign.project_id,
            error=_error_message(exc),
            status_code=_status_code(exc),
        )
    return RedirectResponse(
        url=_safe_next(next, f"/projects/{campaign.project_id}#agent-campaigns"),
        status_code=303,
    )


@router.post("/ui/agent-sessions/{session_id}/pause")
def ui_pause_agent_session(
    session_id: str,
    next: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    agent_session = agent_campaigns_service.get_session(session, session_id)
    agent_campaigns_service.pause_agent_session(session, session_id=session_id, actor_id=actor_id)
    return RedirectResponse(
        url=_safe_next(
            next,
            f"/campaigns/{agent_session.campaign_id}#session-{session_id}",
        ),
        status_code=303,
    )


@router.post("/ui/agent-sessions/{session_id}/cancel")
def ui_cancel_agent_session(
    session_id: str,
    next: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    agent_session = agent_campaigns_service.get_session(session, session_id)
    agent_campaigns_service.cancel_agent_session(session, session_id=session_id, actor_id=actor_id)
    return RedirectResponse(
        url=_safe_next(
            next,
            f"/campaigns/{agent_session.campaign_id}#session-{session_id}",
        ),
        status_code=303,
    )


@router.post("/ui/agent-sessions/{session_id}/resume")
def ui_resume_agent_session(
    session_id: str,
    request: Request,
    next: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> Response:
    agent_session = agent_campaigns_service.get_session(session, session_id)
    try:
        resume_agent_session(
            session,
            settings=settings,
            session_id=session_id,
            actor_id=actor_id,
            provider=provider,
        )
    except BroskiError as exc:
        return _render_campaign_detail(
            request,
            session,
            agent_session.campaign_id,
            error=_error_message(exc),
            status_code=_status_code(exc),
        )
    return RedirectResponse(
        url=_safe_next(
            next,
            f"/campaigns/{agent_session.campaign_id}#session-{session_id}",
        ),
        status_code=303,
    )


ASSESSMENT_STATUS_OPTIONS = (
    "draft",
    "queued",
    "running",
    "awaiting_approval",
    "completed",
    "failed",
    "cancelled",
    "archived",
)
_ASSESSMENT_TAB_STATUSES: dict[str, set[str]] = {
    "active": {"queued", "running", "awaiting_approval"},
    "awaiting": {"awaiting_approval"},
    "completed": {"completed"},
    "drafts": {"draft"},
    "archived": {"archived"},
    "all": set(ASSESSMENT_STATUS_OPTIONS),
}
_STATUS_SORT_ORDER = {
    "running": 0,
    "queued": 1,
    "awaiting_approval": 2,
    "draft": 3,
    "completed": 4,
    "failed": 5,
    "cancelled": 6,
    "archived": 7,
}


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _format_dt(value: datetime | None) -> str:
    normalized = _as_utc(value)
    if normalized is None:
        return "—"
    return normalized.strftime("%Y-%m-%d %H:%M UTC")


def _format_duration(started_at: datetime | None, finished_at: datetime | None) -> str:
    start = _as_utc(started_at)
    if start is None:
        return "—"
    end = _as_utc(finished_at) or datetime.now(UTC)
    seconds = max(0, int((end - start).total_seconds()))
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m {seconds % 60}s"
    hours, remainder = divmod(seconds, 3600)
    return f"{hours}h {remainder // 60}m"


def _assessment_mini_pipeline(
    *,
    status: str,
    evidence_count: int,
    research_count: int,
    validation_count: int,
    findings_count: int,
    exploit_statuses: list[str],
    exploit_outcomes: list[str],
    report_count: int,
) -> list[dict[str, str]]:
    recon = "complete" if evidence_count else "pending"
    research = "complete" if research_count else "pending"
    validation = "complete" if validation_count else "pending"
    findings = "complete" if findings_count else "pending"
    if any(outcome == "success" for outcome in exploit_outcomes) or any(
        item in ("completed", "approved") for item in exploit_statuses
    ):
        exploit = "complete"
    elif "pending_approval" in exploit_statuses:
        exploit = "awaiting_approval"
    elif exploit_statuses:
        exploit = "in_progress"
    else:
        exploit = "pending"
    report = "complete" if report_count else "pending"
    return [
        {"key": "recon", "label": "Recon", "status": recon},
        {"key": "research", "label": "Research", "status": research},
        {"key": "validation", "label": "Validation", "status": validation},
        {"key": "findings", "label": "Findings", "status": findings},
        {"key": "exploitation", "label": "Exploit", "status": exploit},
        {"key": "report", "label": "Report", "status": report},
    ]


@router.get("/assessments", response_class=HTMLResponse)
def ui_assessments(
    request: Request,
    session: Session = Depends(get_session),
) -> Response:
    auth = getattr(request.state, "auth", None)
    projects = acl.filter_accessible_projects(session, project_service.list_projects(session), auth)
    projects_by_id = {project.id: project for project in projects}
    project_ids = list(projects_by_id)
    project_names = {project.id: project.name for project in projects}
    assessments = (
        list(
            session.scalars(
                select(Assessment)
                .where(Assessment.project_id.in_(project_ids))
                .order_by(Assessment.created_at.desc(), Assessment.run_number.desc())
            )
        )
        if project_ids
        else []
    )
    query = request.query_params
    search = (query.get("q") or "").strip()
    status_raw = (query.get("status") or "").strip().lower()
    project_filter = (query.get("project_id") or "").strip()
    mode_filter = (query.get("exploitation_mode") or "").strip().lower()
    per_page = 25
    try:
        page = max(1, int(query.get("page") or "1"))
    except ValueError:
        page = 1

    def matches_base(item: Assessment) -> bool:
        if search:
            haystack = " ".join(
                [
                    project_names.get(item.project_id, ""),
                    item.label or "",
                    item.name or "",
                    item.objective or "",
                    item.id,
                ]
            ).lower()
            if search.lower() not in haystack:
                return False
        if project_filter and item.project_id != project_filter:
            return False
        return not (mode_filter and item.exploitation_mode.lower() != mode_filter)

    base_assessments = [item for item in assessments if matches_base(item)]
    tab_counts = {
        key: sum(1 for item in base_assessments if item.status in statuses)
        for key, statuses in _ASSESSMENT_TAB_STATUSES.items()
    }
    if not status_raw:
        if tab_counts["active"]:
            status_raw = "active"
        elif tab_counts["completed"]:
            status_raw = "completed"
        else:
            status_raw = "all"
    if status_raw in _ASSESSMENT_TAB_STATUSES:
        effective_status = status_raw
        allowed_statuses = _ASSESSMENT_TAB_STATUSES[status_raw]
    elif status_raw in ASSESSMENT_STATUS_OPTIONS:
        effective_status = status_raw
        allowed_statuses = {status_raw}
    else:
        effective_status = "all"
        allowed_statuses = set(ASSESSMENT_STATUS_OPTIONS)
    filtered = [item for item in base_assessments if item.status in allowed_statuses]

    filtered.sort(
        key=lambda item: (
            _as_utc(item.created_at) or datetime.min.replace(tzinfo=UTC),
            item.run_number,
            item.id,
        ),
        reverse=True,
    )
    total = len(filtered)
    pages = max(1, math.ceil(total / per_page))
    page = min(page, pages)
    page_items = filtered[(page - 1) * per_page : page * per_page]
    page_ids = [item.id for item in page_items]

    def grouped_counts(model: Any, *conditions: Any) -> dict[str, int]:
        if not page_ids:
            return {}
        stmt = (
            select(model.assessment_id, func.count())
            .where(model.assessment_id.in_(page_ids))
            .group_by(model.assessment_id)
        )
        for condition in conditions:
            stmt = stmt.where(condition)
        return {str(key): int(value) for key, value in session.execute(stmt).all()}

    evidence_counts = grouped_counts(Evidence)
    research_counts = grouped_counts(ResearchItem)
    validation_counts = grouped_counts(ValidationRecord)
    findings_counts = grouped_counts(Finding)
    report_counts = grouped_counts(Report)
    pending_approvals = grouped_counts(ApprovalRequest, ApprovalRequest.status == "pending")
    high_findings: dict[str, int] = {}
    if page_ids:
        rows = session.execute(
            select(Finding.assessment_id, Finding.severity, func.count())
            .where(Finding.assessment_id.in_(page_ids))
            .group_by(Finding.assessment_id, Finding.severity)
        ).all()
        for aid, severity, count in rows:
            if severity in ("high", "critical"):
                high_findings[str(aid)] = high_findings.get(str(aid), 0) + int(count)
    exploit_statuses: dict[str, list[str]] = {}
    exploit_outcomes: dict[str, list[str]] = {}
    pending_exploitation: dict[str, int] = {}
    latest_report: dict[str, tuple[str, str]] = {}
    latest_plan: dict[str, tuple[str, str]] = {}
    if page_ids:
        for aid, estatus, outcome in session.execute(
            select(
                ExploitationRequest.assessment_id,
                ExploitationRequest.status,
                ExploitationRequest.outcome,
            ).where(ExploitationRequest.assessment_id.in_(page_ids))
        ).all():
            key = str(aid)
            exploit_statuses.setdefault(key, []).append(str(estatus))
            if outcome:
                exploit_outcomes.setdefault(key, []).append(str(outcome))
            if estatus == "pending_approval":
                pending_exploitation[key] = pending_exploitation.get(key, 0) + 1
        for aid, rstatus in session.execute(
            select(Report.assessment_id, Report.status)
            .where(Report.assessment_id.in_(page_ids))
            .order_by(Report.created_at.desc())
        ).all():
            key = str(aid)
            if key not in latest_report:
                latest_report[key] = (str(rstatus) if rstatus else "", "")
        for aid, plan_id, pstatus in session.execute(
            select(
                AssessmentPlan.assessment_id,
                AssessmentPlan.id,
                AssessmentPlan.status,
            )
            .where(AssessmentPlan.assessment_id.in_(page_ids))
            .order_by(AssessmentPlan.created_at.desc())
        ).all():
            key = str(aid)
            if key not in latest_plan:
                latest_plan[key] = (str(plan_id), str(pstatus))

    rows_data: list[dict[str, Any]] = []
    active_statuses = ("queued", "running", "awaiting_approval")
    for item in page_items:
        aid = item.id
        pending_exploit_count = pending_exploitation.get(aid, 0)
        pending_tool_count = pending_approvals.get(aid, 0)
        attention = (
            item.status == "awaiting_approval"
            or pending_exploit_count > 0
            or pending_tool_count > 0
        )
        tone = "attention" if attention else ("danger" if item.status == "failed" else "")
        report_info = latest_report.get(aid)
        plan_info = latest_plan.get(aid)
        rows_data.append(
            {
                "assessment": item,
                "project_name": project_names.get(item.project_id, item.project_id),
                "short_id": aid[:8],
                "goal": item.objective or "—",
                "label": item.label or item.name or "—",
                "findings_total": findings_counts.get(aid, 0),
                "findings_high": high_findings.get(aid, 0),
                "report_count": report_counts.get(aid, 0),
                "latest_report_status": report_info[0] if report_info else "",
                "pending_approvals": pending_tool_count,
                "pending_exploitation": pending_exploit_count,
                "latest_plan_id": plan_info[0] if plan_info else "",
                "latest_plan_status": plan_info[1] if plan_info else "",
                "pipeline": _assessment_mini_pipeline(
                    status=item.status,
                    evidence_count=evidence_counts.get(aid, 0),
                    research_count=research_counts.get(aid, 0),
                    validation_count=validation_counts.get(aid, 0),
                    findings_count=findings_counts.get(aid, 0),
                    exploit_statuses=exploit_statuses.get(aid, []),
                    exploit_outcomes=exploit_outcomes.get(aid, []),
                    report_count=report_counts.get(aid, 0),
                ),
                "created_label": _format_dt(item.created_at),
                "started_label": _format_dt(item.started_at),
                "finished_label": _format_dt(item.finished_at),
                "duration": _format_duration(item.started_at, item.finished_at),
                "attention": attention,
                "tone": tone,
            }
        )

    base_params: dict[str, Any] = {
        "q": search,
        "status": effective_status,
        "project_id": project_filter,
        "exploitation_mode": mode_filter,
    }

    def query_url(**overrides: Any) -> str:
        params = dict(base_params)
        for key, value in overrides.items():
            if value in (None, ""):
                params.pop(key, None)
            else:
                params[key] = value
        clean = {key: value for key, value in params.items() if value not in (None, "")}
        return "/assessments" + (f"?{urlencode(clean)}" if clean else "")

    tabs = [
        {
            "key": key,
            "label": label,
            "count": tab_counts[key],
            "href": query_url(status=key, page=1),
            "active": effective_status == key,
        }
        for key, label in (
            ("active", "Active"),
            ("awaiting", "Awaiting approval"),
            ("completed", "Completed"),
            ("drafts", "Drafts"),
            ("archived", "Archived"),
            ("all", "All"),
        )
    ]
    page_numbers = [
        {
            "number": number,
            "href": query_url(page=number),
            "active": number == page,
        }
        for number in range(max(1, page - 2), min(pages, page + 2) + 1)
    ]
    prev_url = query_url(page=page - 1) if page > 1 else ""
    next_url = query_url(page=page + 1) if page < pages else ""
    clear_url = "/assessments"
    filters_active = bool(search or project_filter or mode_filter or (query.get("status") or ""))
    live_refresh = (
        any(row["assessment"].status in active_statuses for row in rows_data)
        or tab_counts["active"] > 0
    )
    return templates.TemplateResponse(
        request,
        "assessments.html",
        {
            "rows": rows_data,
            "projects": sorted(projects, key=lambda item: item.name.lower()),
            "tabs": tabs,
            "statuses": ASSESSMENT_STATUS_OPTIONS,
            "status_options": [
                ("all", "All statuses"),
                ("active", "Active (queued/running/awaiting)"),
                ("awaiting", "Awaiting approval"),
                ("completed", "Completed"),
                ("drafts", "Drafts"),
                ("archived", "Archived"),
                *[(status, status) for status in ASSESSMENT_STATUS_OPTIONS],
            ],
            "filters": {
                "q": search,
                "status": effective_status,
                "status_raw": effective_status,
                "project_id": project_filter,
                "exploitation_mode": mode_filter,
            },
            "tabs_counts": tab_counts,
            "pagination": {
                "page": page,
                "pages": pages,
                "total": total,
                "per_page": per_page,
                "prev_url": prev_url,
                "next_url": next_url,
                "page_numbers": page_numbers,
            },
            "clear_url": clear_url,
            "filters_active": filters_active,
            "live_refresh": live_refresh,
        },
    )


def _assessment_pipeline(
    *,
    assessment: Any,
    assets: list[Any],
    services: list[Any],
    evidence: list[Any],
    jobs: list[Any],
    recon_endpoints: list[Any],
    recon_coverage: list[Any],
    research_items: list[Any],
    validation_records: list[Any],
    findings: list[Any],
    exploitation_requests: list[Any],
    reports: list[Any],
) -> list[dict[str, Any]]:
    recon_count = (
        len(assets)
        + len(services)
        + len(evidence)
        + len(jobs)
        + len(recon_endpoints)
        + len(recon_coverage)
    )
    if assets and (services or recon_endpoints or evidence or recon_coverage):
        recon_status = "complete"
    elif recon_count:
        recon_status = "in_progress"
    else:
        recon_status = "pending"
    research_status = "complete" if research_items else "pending"
    validation_confirmed = sum(1 for record in validation_records if record.verdict == "confirmed")
    validation_status = "complete" if validation_records else "pending"
    finding_status = "complete" if findings else "pending"
    request_statuses = [item.status for item in exploitation_requests]
    artifact_runs = [
        run
        for item in research_items
        if isinstance(item.details, dict)
        for run in [item.details.get("artifact_execution")]
        if isinstance(run, dict)
    ]
    terminal = assessment.status in ("completed", "failed", "cancelled", "archived")
    if any(run.get("status") == "completed" for run in artifact_runs):
        exploit_status = "complete"
        exploit_summary = (
            f"{len(exploitation_requests)} request(s) · "
            f"{len(artifact_runs)} artifact execution(s) · completed"
        )
    elif any(item.outcome == "success" for item in exploitation_requests):
        exploit_status = "complete"
        exploit_summary = f"{len(exploitation_requests)} request(s) · successful PoC"
    elif "pending_approval" in request_statuses:
        exploit_status = "awaiting_approval"
        exploit_summary = f"{len(exploitation_requests)} request(s) · awaiting approval"
    elif artifact_runs:
        exploit_status = "in_progress"
        exploit_summary = (
            f"{len(exploitation_requests)} request(s) · "
            f"{len(artifact_runs)} artifact execution(s) · no successful artifact"
        )
    elif (
        any(status in ("approved", "completed") for status in request_statuses)
        or exploitation_requests
    ):
        exploit_status = "in_progress"
        exploit_summary = f"{len(exploitation_requests)} request(s) · in progress"
    elif terminal:
        exploit_status = "not_performed"
        exploit_summary = "0 request(s) · not performed"
    else:
        exploit_status = "pending"
        exploit_summary = "0 request(s) · pending"
    if reports:
        latest_report = max(reports, key=lambda item: item.created_at)
        report_status = str(latest_report.status)
        report_summary = f"{len(reports)} report(s) · latest {report_status}"
    elif terminal:
        report_status = "not_performed"
        report_summary = "0 report(s) · not generated"
    else:
        report_status = "pending"
        report_summary = "0 report(s) · pending"
    return [
        {
            "key": "recon",
            "label": "Recon",
            "status": recon_status,
            "summary": (
                f"{len(assets)} assets · {len(services)} services · "
                f"{len(evidence)} evidence · {len(recon_coverage)} coverage"
            ),
            "href": "#recon",
        },
        {
            "key": "research",
            "label": "Research",
            "status": research_status,
            "summary": f"{len(research_items)} research item(s)",
            "href": "#research",
        },
        {
            "key": "validation",
            "label": "Validation",
            "status": validation_status,
            "summary": f"{validation_confirmed} confirmed / {len(validation_records)} total",
            "href": "#validation",
        },
        {
            "key": "findings",
            "label": "Findings",
            "status": finding_status,
            "summary": f"{len(findings)} finding(s)",
            "href": "#findings",
        },
        {
            "key": "exploitation",
            "label": "Exploitation",
            "status": exploit_status,
            "summary": exploit_summary,
            "href": "#exploitation",
        },
        {
            "key": "report",
            "label": "Report",
            "status": report_status,
            "summary": report_summary,
            "href": "#reports",
        },
    ]


@router.get("/assessments/{assessment_id}", response_class=HTMLResponse)
def ui_assessment_detail(
    assessment_id: str,
    request: Request,
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings),
) -> Response:
    try:
        with assessments_service.use_assessment(session, assessment_id) as assessment:
            project = project_service.get_project(session, assessment.project_id)
            findings = findings_service.list_findings(session, project_id=assessment.project_id)
            evidences = evidence_service.list_evidence(session, project_id=assessment.project_id)
            assets = inventory_service.list_assets(session, project_id=assessment.project_id)
            services = inventory_service.list_services(session, project_id=assessment.project_id)
            jobs = job_service.list_jobs(session, project_id=assessment.project_id)
            approvals = job_service.list_approvals(session, project_id=assessment.project_id)
            plans = plans_service.list_plans(session, project_id=assessment.project_id)
            reports = reports_service.list_reports(session, project_id=assessment.project_id)
            research_items = research_service.list_research_items(
                session, project_id=assessment.project_id
            )
            validation_records = validation_service.list_validation_records(
                session, project_id=assessment.project_id
            )
            exploitation_requests = exploitation_service.list_exploitation_requests(
                session, project_id=assessment.project_id
            )
            recon_endpoints = recon_service.list_endpoints(
                session, project_id=assessment.project_id
            )
            recon_coverage = recon_service.list_coverage(session, project_id=assessment.project_id)
            audit_events = list_audit_events(session, assessment_id=assessment_id, limit=100)
            pipeline = _assessment_pipeline(
                assessment=assessment,
                assets=assets,
                services=services,
                evidence=evidences,
                jobs=jobs,
                recon_endpoints=recon_endpoints,
                recon_coverage=recon_coverage,
                research_items=research_items,
                validation_records=validation_records,
                findings=findings,
                exploitation_requests=exploitation_requests,
                reports=reports,
            )
            research_by_id = {item.id: item for item in research_items}
            evidence_by_id = {item.id: item for item in evidences}
            artifact_runs = [
                {"item": item, "run": dict(run)}
                for item in research_items
                if isinstance(item.details, dict)
                for run in [item.details.get("artifact_execution")]
                if isinstance(run, dict)
            ]
            from broski.domain import exploit_review as _exploit_review
            from broski.domain import target_requests as _target_requests

            artifact_reviews = {
                review.sha256: review.snapshot()
                for review in _exploit_review.list_artifact_reviews(
                    data_dir=settings.app.data_dir, settings=settings.exploit_review
                )
            }
            target_requests = _target_requests.list_target_requests(
                session, project_id=assessment.project_id
            )
            job_counts: dict[str, int] = {}
            for job in jobs:
                job_counts[job.status] = job_counts.get(job.status, 0) + 1
            failed_jobs = [job for job in jobs if job.status in ("failed", "denied")]
            other_jobs = [job for job in jobs if job.status not in ("failed", "denied")]
            return templates.TemplateResponse(
                request,
                "assessment_detail.html",
                {
                    "assessment": assessment,
                    "project": project,
                    "findings": findings,
                    "evidences": evidences,
                    "assets": assets,
                    "services": services,
                    "jobs": jobs,
                    "approvals": approvals,
                    "plans": plans,
                    "reports": reports,
                    "research_items": research_items,
                    "research_by_id": research_by_id,
                    "evidence_by_id": evidence_by_id,
                    "artifact_runs": artifact_runs,
                    "artifact_reviews": artifact_reviews,
                    "target_requests": target_requests,
                    "job_counts": job_counts,
                    "failed_jobs": failed_jobs,
                    "other_jobs": other_jobs,
                    "recon_endpoints": recon_endpoints,
                    "recon_coverage": recon_coverage,
                    "validation_records": validation_records,
                    "exploitation_requests": exploitation_requests,
                    "audit_events": audit_events,
                    "pipeline": pipeline,
                    "latest_report": (
                        max(reports, key=lambda item: item.created_at) if reports else None
                    ),
                    "latest_plan": (
                        max(plans, key=lambda item: item.created_at) if plans else None
                    ),
                    "live_refresh": assessment.status in ("queued", "running", "awaiting_approval"),
                    "created_label": _format_dt(assessment.created_at),
                    "started_label": _format_dt(assessment.started_at),
                    "finished_label": _format_dt(assessment.finished_at),
                    "duration": _format_duration(assessment.started_at, assessment.finished_at),
                },
            )
    except BroskiError as exc:
        return _render_projects(request, session, error=exc.message, status_code=exc.status_code)


@router.post("/ui/projects/{project_id}/assessments/rerun")
def ui_rerun_assessment(
    project_id: str,
    request: Request,
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
    provider: LLMProvider = Depends(get_llm_provider),
) -> Response:
    try:
        project = project_service.get_project(session, project_id)
        latest = assessments_service.latest_assessment(session, project_id)
        if latest is None:
            raise ValidationError("No assessment exists to rerun.", code="assessment_not_found")
        new_assessment = assessments_service.create_assessment(
            session,
            project_id=project_id,
            actor_id=actor_id,
            objective=latest.objective or project.goal,
            label=latest.label,
            name=latest.name,
            exploitation_mode=latest.exploitation_mode,
            orchestration_mode=latest.orchestration_mode,
            max_tasks=latest.max_tasks,
            allow_recon_loop=latest.allow_recon_loop,
            recon_approval_policy=latest.recon_approval_policy,
            exploitation_requires_validation=getattr(
                latest, "exploitation_requires_validation", True
            ),
            lab_allow_llm_poc=getattr(latest, "lab_allow_llm_poc", False),
            llm_budget=(latest.config_snapshot or {}).get("llm_budget"),
        )
        try:
            with assessments_service.use_assessment(session, new_assessment.id) as current:
                create_assessment_plan(
                    session,
                    settings=settings,
                    project_id=project_id,
                    actor_id=actor_id,
                    objective=current.objective,
                    max_tasks=current.max_tasks,
                    allow_recon_loop=current.allow_recon_loop,
                    background=True,
                    orchestration_mode=current.orchestration_mode,
                    provider=provider,
                )
        except Exception:
            session.rollback()
            fresh = session.get(Assessment, new_assessment.id)
            if fresh is not None:
                session.delete(fresh)
                session.commit()
            raise
    except (BroskiError, ValueError) as exc:
        return _render_projects(
            request,
            session,
            error=_error_message(exc),
            status_code=_status_code(exc),
        )
    return RedirectResponse(url=f"/assessments/{new_assessment.id}", status_code=303)


@router.post("/ui/projects/{project_id}/assessments")
def ui_start_assessment(
    project_id: str,
    request: Request,
    objective: str = Form(default=""),
    label: str = Form(default=""),
    max_tasks: str = Form(default="12"),
    allow_recon_loop: str | None = Form(default=None),
    background: str | None = Form(default=None),
    exploitation_mode: str = Form(default=""),
    exploitation_mode_confirm: str | None = Form(default=None),
    orchestration_mode: str = Form(default=""),
    recon_approval_policy: str = Form(default=""),
    exploitation_requires_validation: str = Form(default="true"),
    lab_allow_llm_poc: str = Form(default="false"),
    llm_max_calls: str = Form(default="40"),
    llm_max_total_tokens: str = Form(default="200000"),
    llm_phase_recon: str = Form(default=""),
    llm_phase_research: str = Form(default=""),
    llm_phase_validation: str = Form(default=""),
    llm_phase_analysis: str = Form(default=""),
    llm_unlimited: str | None = Form(default=None),
    llm_unlimited_confirm: str | None = Form(default=None),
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
        project = project_service.get_project(session, project_id)
        resolved_mode = exploitation_mode.strip().lower() or project.exploitation_mode or "copilot"
        if resolved_mode == "auto" and exploitation_mode_confirm != "true":
            raise ValidationError(
                "Auto-exploit override requires explicit confirmation.",
                code="confirmation_required",
            )
        resolved_orchestration = (
            orchestration_mode.strip().lower()
            if orchestration_mode.strip()
            else project.default_orchestration_mode
        )

        def _parse_budget_value(raw: str, label: str) -> int | None:
            text = raw.strip()
            if not text:
                return None
            try:
                value = int(text)
            except ValueError as exc:
                raise ValidationError(
                    f"{label} must be an integer or blank for unlimited",
                    code="invalid_llm_budget",
                ) from exc
            if value < 1:
                raise ValidationError(
                    f"{label} must be a positive integer or blank for unlimited",
                    code="invalid_llm_budget",
                )
            return value

        phase_limits: dict[str, int] = {}
        for phase_name, raw_value in (
            ("recon", llm_phase_recon),
            ("research", llm_phase_research),
            ("validation", llm_phase_validation),
            ("analysis", llm_phase_analysis),
        ):
            parsed_phase = _parse_budget_value(raw_value, f"llm_phase_{phase_name}")
            if parsed_phase is not None:
                phase_limits[phase_name] = parsed_phase
        unlimited_budget = llm_unlimited == "true"
        llm_budget = {
            "max_calls": (
                None if unlimited_budget else _parse_budget_value(llm_max_calls, "llm_max_calls")
            ),
            "max_total_tokens": (
                None
                if unlimited_budget
                else _parse_budget_value(llm_max_total_tokens, "llm_max_total_tokens")
            ),
            "phase_max_calls": phase_limits,
            "unlimited_confirmed": llm_unlimited_confirm == "true",
        }
        if (
            llm_budget["max_calls"] is None or llm_budget["max_total_tokens"] is None
        ) and llm_unlimited_confirm != "true":
            raise ValidationError(
                "Unlimited LLM budget requires explicit confirmation.",
                code="budget_unlimited_confirmation_required",
            )
        assessment = assessments_service.create_assessment(
            session,
            project_id=project_id,
            actor_id=actor_id,
            objective=objective.strip() or None,
            label=label.strip() or None,
            max_tasks=max_tasks_value,
            allow_recon_loop=allow_recon_loop == "true",
            exploitation_mode=resolved_mode,
            orchestration_mode=resolved_orchestration,
            recon_approval_policy=(recon_approval_policy.strip().lower() or None),
            exploitation_requires_validation=(
                exploitation_requires_validation.strip().lower() != "false"
            ),
            lab_allow_llm_poc=(lab_allow_llm_poc.strip().lower() == "true"),
            llm_budget=llm_budget,
        )
        try:
            with assessments_service.use_assessment(session, assessment.id) as current:
                create_assessment_plan(
                    session,
                    settings=settings,
                    project_id=project_id,
                    actor_id=actor_id,
                    objective=current.objective,
                    max_tasks=current.max_tasks,
                    allow_recon_loop=current.allow_recon_loop,
                    background=background != "false",
                    orchestration_mode=current.orchestration_mode,
                    provider=provider,
                )
        except Exception:
            session.rollback()
            fresh = session.get(Assessment, assessment.id)
            if fresh is not None:
                session.delete(fresh)
                session.commit()
            raise
    except (BroskiError, ValueError) as exc:
        return _render_project_detail(
            request,
            session,
            project_id,
            error=_error_message(exc),
            status_code=_status_code(exc),
        )
    return RedirectResponse(url=f"/assessments/{assessment.id}", status_code=303)


@router.post("/ui/assessments/{assessment_id}/cancel")
def ui_cancel_assessment(
    assessment_id: str,
    request: Request,
    next: str = Form(default=""),
    confirm: str | None = Form(default=None),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        if confirm != "true":
            raise ValidationError(
                "Explicit confirmation required to cancel this assessment.",
                code="confirmation_required",
            )
        assessment = assessments_service.get_assessment(session, assessment_id)
        plans = plans_service.list_plans(session, project_id=assessment.project_id)
        for plan in plans:
            if plan.assessment_id == assessment_id and plan.status not in (
                "completed",
                "failed",
                "blocked",
                "cancelled",
            ):
                plans_service.cancel_plan(session, plan_id=plan.id, actor_id=actor_id)
        assessment = assessments_service.get_assessment(session, assessment_id)
        assessments_service.update_assessment_status(
            session, assessment, "cancelled", actor_id=actor_id
        )
        session.commit()
    except BroskiError as exc:
        return _render_projects(request, session, error=exc.message, status_code=exc.status_code)
    return RedirectResponse(url=_safe_next(next, f"/assessments/{assessment_id}"), status_code=303)


@router.post("/ui/assessments/{assessment_id}/archive")
def ui_archive_assessment(
    assessment_id: str,
    request: Request,
    next: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
) -> Response:
    try:
        assessment = assessments_service.get_assessment(session, assessment_id)
        assessments_service.update_assessment_status(
            session, assessment, "archived", actor_id=actor_id
        )
        session.commit()
    except BroskiError as exc:
        return _render_projects(request, session, error=exc.message, status_code=exc.status_code)
    return RedirectResponse(url=_safe_next(next, "/assessments"), status_code=303)


def _render_exploit_artifacts(
    request: Request,
    settings: Settings,
    *,
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    reviews = []
    for review in exploit_review_service.list_artifact_reviews(
        data_dir=settings.app.data_dir, settings=settings.exploit_review
    ):
        item = review.snapshot()
        item["preview"] = exploit_review_service.artifact_preview(review)
        reviews.append(item)
    return templates.TemplateResponse(
        request,
        "exploit_artifacts.html",
        {"reviews": reviews, "error": error},
        status_code=status_code,
    )


@router.get("/exploit-artifacts", response_class=HTMLResponse)
def ui_exploit_artifacts(
    request: Request,
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings),
) -> Response:
    return _render_exploit_artifacts(request, settings)


@router.post("/ui/exploit-artifacts/quarantine")
def ui_quarantine_exploit_artifact(
    request: Request,
    url: str = Form(...),
    filename: str = Form(default=""),
    cve_id: str = Form(default=""),
    note: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> Response:
    try:
        review = exploit_review_service.fetch_and_quarantine_url(
            url,
            data_dir=settings.app.data_dir,
            filename=filename.strip() or None,
            cve_id=cve_id.strip() or None,
            note=note,
            settings=settings.exploit_review,
        )
        record_audit_event(
            session,
            actor_id=actor_id,
            action="exploit_artifact.quarantined",
            entity_type="exploit_artifact",
            entity_id=review.sha256,
            details=review.snapshot(),
        )
        session.commit()
    except (BroskiError, ValueError) as exc:
        reviews = [
            {**r.snapshot(), "preview": exploit_review_service.artifact_preview(r)}
            for r in exploit_review_service.list_artifact_reviews(
                data_dir=settings.app.data_dir, settings=settings.exploit_review
            )
        ]
        return templates.TemplateResponse(
            request,
            "exploit_artifacts.html",
            {"reviews": reviews, "error": str(exc)},
            status_code=422,
        )
    return RedirectResponse(url="/exploit-artifacts", status_code=303)


@router.post("/ui/exploit-artifacts/{sha256}/decision")
def ui_decide_exploit_artifact(
    sha256: str,
    approve: str = Form(...),
    note: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> Response:
    try:
        before = exploit_review_service.load_artifact_review(
            sha256, data_dir=settings.app.data_dir, settings=settings.exploit_review
        ).snapshot()
        review = exploit_review_service.review_artifact_decision(
            sha256,
            data_dir=settings.app.data_dir,
            actor_id=actor_id,
            approve=approve == "approve",
            note=note,
            settings=settings.exploit_review,
        )
        record_audit_event(
            session,
            actor_id=actor_id,
            action="exploit_artifact.approved"
            if approve == "approve"
            else "exploit_artifact.rejected",
            entity_type="exploit_artifact",
            entity_id=sha256,
            before=before,
            after=review.snapshot(),
            details={"note": note},
        )
        session.commit()
    except (BroskiError, ValueError):
        return RedirectResponse(url="/exploit-artifacts", status_code=303)
    return RedirectResponse(url="/exploit-artifacts", status_code=303)


@router.post("/ui/exploit-artifacts/{sha256}/validate")
def ui_validate_exploit_artifact(
    sha256: str,
    assessment_id: str = Form(default=""),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> Response:
    try:
        manager_url = settings.tool_runner.manager_url or ""
        if not manager_url:
            raise ValueError("tool_runner.manager_url is not configured")
        token = os.environ.get(settings.tool_runner.manager_token_env or "") or ""
        review = exploit_review_service.record_dynamic_validation(
            sha256,
            data_dir=settings.app.data_dir,
            assessment_id=assessment_id.strip() or "review",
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
            details={"result": review.metadata.get("dynamic_validation")},
        )
        session.commit()
    except (BroskiError, ValueError):
        pass
    return RedirectResponse(url="/exploit-artifacts", status_code=303)


@router.post("/ui/exploit-artifacts/{sha256}/execute")
def ui_execute_exploit_artifact(
    sha256: str,
    request: Request,
    project_id: str = Form(...),
    target: str = Form(...),
    port: str = Form(default=""),
    protocol: str = Form(default="tcp"),
    confirm: str | None = Form(default=None),
    timeout_seconds: str = Form(default="60"),
    command: str = Form(default="id"),
    session: Session = Depends(get_session),
    actor_id: str = Depends(get_actor_id),
    settings: Settings = Depends(get_settings),
) -> Response:
    try:
        try:
            port_value = int(port.strip()) if port.strip() else None
            timeout_value = float(timeout_seconds.strip() or "60")
        except ValueError as exc:
            raise ValidationError(
                "port/timeout must be numeric", code="invalid_artifact_execution"
            ) from exc
        result = __import__(
            "broski.domain.exploit_artifact_execution",
            fromlist=["execute_approved_artifact"],
        ).execute_approved_artifact(
            session,
            settings=settings,
            actor_id=actor_id,
            project_id=project_id.strip(),
            sha256=sha256,
            target=target.strip(),
            port=port_value,
            protocol=protocol.strip().lower() or "tcp",
            confirm=confirm == "true",
            timeout_seconds=timeout_value,
            command=command.strip() or "id",
        )
    except (BroskiError, ValueError) as exc:
        return _render_exploit_artifacts(request, settings, error=str(exc), status_code=422)
    return RedirectResponse(
        url=f"/exploit-artifacts?executed={result.get('evidence_id')}",
        status_code=303,
    )
