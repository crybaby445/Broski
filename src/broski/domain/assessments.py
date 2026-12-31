"""Assessment template/snapshot and run domain services."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from broski.core.errors import NotFoundError, ValidationError
from broski.db.assessment_context import (
    AssessmentContext,
    current_assessment_context,
    use_assessment_context,
)
from broski.db.models import (
    ASSESSMENT_STATUSES,
    Assessment,
    AssessmentProject,
    AuthorizationRecord,
    ScopeRule,
    utcnow,
)
from broski.domain.audit import record_audit_event
from broski.domain.llm_budget import normalize_assessment_llm_budget
from broski.domain.recon_approval import (
    DEFAULT_RECON_APPROVAL_POLICY,
    normalize_recon_approval_policy,
)

ASSESSMENT_TERMINAL_STATUSES = frozenset({"completed", "failed", "cancelled", "archived"})


@dataclass
class _AuthorizationView:
    id: str
    authorizer: str
    approval_reference: str
    authorized_targets: list[str]
    document_filename: str | None = None
    document_path: str | None = None
    document_sha256: str | None = None


@dataclass
class _RuleView:
    id: str
    action: str
    target_type: str
    target_value: str
    ports: list[int] | None = None
    protocols: list[str] | None = None
    methods: list[str] | None = None
    max_rate_per_second: float | None = None
    max_concurrency: int | None = None


@dataclass
class EffectiveProject:
    """Project view backed by an Assessment snapshot when one is active."""

    _project: AssessmentProject
    authorization: _AuthorizationView | None = None
    scope_rules: list[_RuleView] = field(default_factory=list)
    restrictions: dict[str, Any] = field(default_factory=dict)
    exploitation_mode: str = "copilot"
    recon_approval_policy: str = DEFAULT_RECON_APPROVAL_POLICY

    def __getattr__(self, name: str) -> Any:
        return getattr(self._project, name)


def _authorization_snapshot(authorization: AuthorizationRecord) -> dict[str, Any]:
    return {
        "id": authorization.id,
        "project_id": authorization.project_id,
        "authorizer": authorization.authorizer,
        "approval_reference": authorization.approval_reference,
        "authorized_targets": list(authorization.authorized_targets or []),
        "document_filename": authorization.document_filename,
        "document_path": authorization.document_path,
        "document_sha256": authorization.document_sha256,
    }


def _rule_snapshot(rule: ScopeRule) -> dict[str, Any]:
    return {
        "id": rule.id,
        "project_id": rule.project_id,
        "action": rule.action,
        "target_type": rule.target_type,
        "target_value": rule.target_value,
        "ports": list(rule.ports) if rule.ports is not None else None,
        "protocols": list(rule.protocols) if rule.protocols is not None else None,
        "methods": list(rule.methods) if rule.methods is not None else None,
        "max_rate_per_second": rule.max_rate_per_second,
        "max_concurrency": rule.max_concurrency,
    }


def build_snapshot(
    project: AssessmentProject,
    *,
    llm_budget: dict[str, Any] | None = None,
    recon_approval_policy: str | None = None,
    exploitation_requires_validation: bool = True,
) -> dict[str, Any]:
    authorization = (
        _authorization_snapshot(project.authorization)
        if project.authorization is not None
        else None
    )
    scope_rules = [_rule_snapshot(rule) for rule in project.scope_rules]
    config = {
        "project_id": project.id,
        "name": project.name,
        "client": project.client,
        "exploitation_mode": project.exploitation_mode,
        "restrictions": dict(project.restrictions or {}),
        "description": project.description,
        "goal": project.goal,
        "default_max_tasks": project.default_max_tasks,
        "default_allow_recon_loop": project.default_allow_recon_loop,
        "default_orchestration_mode": project.default_orchestration_mode,
        "default_recon_approval_policy": project.default_recon_approval_policy,
        "recon_approval_policy": (
            recon_approval_policy
            if recon_approval_policy is not None
            else project.default_recon_approval_policy
        ),
        "llm_budget": llm_budget,
        "exploitation_requires_validation": exploitation_requires_validation,
        "authorization": authorization,
        "scope_rules": scope_rules,
    }
    payload = json.dumps(config, sort_keys=True, separators=(",", ":"), default=str)
    return {
        "authorization": authorization,
        "scope_rules": scope_rules,
        "config": config,
        "hash": hashlib.sha256(payload.encode("utf-8")).hexdigest(),
    }


def assessment_snapshot(assessment: Assessment) -> dict[str, Any]:
    return {
        "id": assessment.id,
        "project_id": assessment.project_id,
        "run_number": assessment.run_number,
        "label": assessment.label,
        "name": assessment.name,
        "status": assessment.status,
        "objective": assessment.objective,
        "goals_snapshot": list(assessment.goals_snapshot or []),
        "authorization_snapshot": assessment.authorization_snapshot,
        "scope_snapshot": list(assessment.scope_snapshot or []),
        "config_snapshot": assessment.config_snapshot or {},
        "config_hash": assessment.config_hash,
        "exploitation_mode": assessment.exploitation_mode,
        "recon_approval_policy": assessment.recon_approval_policy,
        "exploitation_requires_validation": assessment.exploitation_requires_validation,
        "lab_allow_llm_poc": assessment.lab_allow_llm_poc,
        "orchestration_mode": assessment.orchestration_mode,
        "max_tasks": assessment.max_tasks,
        "allow_recon_loop": assessment.allow_recon_loop,
        "llm_budget": (assessment.config_snapshot or {}).get("llm_budget"),
        "llm_calls": assessment.llm_calls,
        "llm_total_tokens": assessment.llm_total_tokens,
        "llm_phase_calls": dict(assessment.llm_phase_calls or {}),
        "created_by": assessment.created_by,
        "created_at": assessment.created_at.isoformat() if assessment.created_at else None,
        "started_at": assessment.started_at.isoformat() if assessment.started_at else None,
        "finished_at": assessment.finished_at.isoformat() if assessment.finished_at else None,
        "updated_at": assessment.updated_at.isoformat() if assessment.updated_at else None,
    }


def get_assessment(session: Session, assessment_id: str) -> Assessment:
    stmt = (
        select(Assessment)
        .options(selectinload(Assessment.project))
        .where(Assessment.id == assessment_id)
        .execution_options(populate_existing=True)
    )
    assessment = session.scalars(stmt).first()
    if assessment is None:
        raise NotFoundError(f"Assessment '{assessment_id}' not found")
    return assessment


def list_assessments(session: Session, *, project_id: str) -> list[Assessment]:
    return list(
        session.scalars(
            select(Assessment)
            .where(Assessment.project_id == project_id)
            .order_by(Assessment.run_number.desc())
        )
    )


def latest_assessment(session: Session, project_id: str) -> Assessment | None:
    return session.scalars(
        select(Assessment)
        .where(Assessment.project_id == project_id)
        .order_by(Assessment.run_number.desc())
        .limit(1)
    ).first()


def ensure_default_assessment(
    session: Session, project: AssessmentProject, *, actor_id: str = "system"
) -> Assessment:
    existing = latest_assessment(session, project.id)
    if existing is not None:
        return existing
    return create_assessment(
        session,
        project_id=project.id,
        actor_id=actor_id,
        label="Initial assessment",
        status="draft",
        ensure_snapshot=False,
    )


def _apply_snapshot(
    assessment: Assessment,
    project: AssessmentProject,
    *,
    llm_budget: dict[str, Any] | None = None,
    recon_approval_policy: str | None = None,
    exploitation_requires_validation: bool = True,
) -> None:
    snapshot = build_snapshot(
        project,
        llm_budget=llm_budget,
        recon_approval_policy=recon_approval_policy,
        exploitation_requires_validation=exploitation_requires_validation,
    )
    assessment.authorization_snapshot = snapshot["authorization"]
    assessment.scope_snapshot = snapshot["scope_rules"]
    assessment.config_snapshot = snapshot["config"]
    assessment.config_hash = snapshot["hash"]


def refresh_draft_assessment_snapshot(
    session: Session, project: AssessmentProject
) -> Assessment | None:
    assessment = latest_assessment(session, project.id)
    if assessment is None or assessment.status != "draft":
        return assessment
    session.flush()
    session.expire(project, ["authorization", "scope_rules"])
    assessment.recon_approval_policy = project.default_recon_approval_policy
    _apply_snapshot(
        assessment,
        project,
        llm_budget=(assessment.config_snapshot or {}).get("llm_budget"),
        recon_approval_policy=assessment.recon_approval_policy,
        exploitation_requires_validation=(
            assessment.exploitation_requires_validation
            if hasattr(assessment, "exploitation_requires_validation")
            else True
        ),
    )
    if project.goal:
        assessment.goals_snapshot = [project.goal]
    assessment.updated_at = utcnow()
    session.flush()
    return assessment


def create_assessment(
    session: Session,
    *,
    project_id: str,
    actor_id: str,
    objective: str | None = None,
    goals: list[str] | None = None,
    label: str | None = None,
    name: str | None = None,
    exploitation_mode: str | None = None,
    orchestration_mode: str | None = None,
    max_tasks: int | None = None,
    allow_recon_loop: bool | None = None,
    llm_budget: Any = None,
    recon_approval_policy: str | None = None,
    exploitation_requires_validation: bool = True,
    lab_allow_llm_poc: bool = False,
    status: str = "draft",
    ensure_snapshot: bool = True,
    commit: bool = True,
) -> Assessment:
    project = session.scalars(
        select(AssessmentProject)
        .options(
            selectinload(AssessmentProject.authorization),
            selectinload(AssessmentProject.scope_rules),
        )
        .where(AssessmentProject.id == project_id)
        .execution_options(populate_existing=True)
    ).first()
    if project is None:
        raise NotFoundError(f"Project '{project_id}' not found")
    if status not in ASSESSMENT_STATUSES:
        raise ValidationError(
            f"Invalid assessment status '{status}'", code="invalid_assessment_status"
        )
    if exploitation_mode is not None:
        normalized_mode = exploitation_mode.strip().lower()
        if normalized_mode not in ("copilot", "auto"):
            raise ValidationError(
                f"Invalid exploitation mode '{exploitation_mode}'",
                code="invalid_exploitation_mode",
            )
    elif project.exploitation_mode:
        normalized_mode = project.exploitation_mode
    else:
        normalized_mode = "copilot"
    normalized_orchestration = (
        (orchestration_mode or project.default_orchestration_mode or "autonomous").strip().lower()
    )
    if normalized_orchestration not in ("standard", "autonomous"):
        raise ValidationError(
            f"Invalid orchestration mode '{normalized_orchestration}'",
            code="invalid_orchestration_mode",
        )
    resolved_max_tasks = (
        int(max_tasks) if max_tasks is not None else int(project.default_max_tasks or 8)
    )
    if not 1 <= resolved_max_tasks <= 12:
        raise ValidationError("max_tasks must be between 1 and 12", code="invalid_plan_config")
    resolved_recon = (
        bool(allow_recon_loop)
        if allow_recon_loop is not None
        else bool(project.default_allow_recon_loop)
    )
    resolved_recon_approval_policy = normalize_recon_approval_policy(
        recon_approval_policy
        if recon_approval_policy is not None
        else project.default_recon_approval_policy
    )
    resolved_goal = objective.strip() if isinstance(objective, str) and objective.strip() else None
    if resolved_goal is None and goals:
        first_goal = str(goals[0]).strip() if goals else ""
        resolved_goal = first_goal or None
    if resolved_goal is None:
        resolved_goal = project.goal
    resolved_goals = [resolved_goal] if resolved_goal else []
    resolved_objective = resolved_goal
    normalized_llm_budget = normalize_assessment_llm_budget(llm_budget)
    max_run_number = session.scalar(
        select(func.max(Assessment.run_number)).where(Assessment.project_id == project_id)
    )
    run_number = int(max_run_number or 0) + 1
    assessment = Assessment(
        project_id=project_id,
        run_number=run_number,
        label=label.strip()[:255] if isinstance(label, str) and label.strip() else None,
        name=name.strip()[:255] if isinstance(name, str) and name.strip() else None,
        status=status,
        objective=resolved_objective[:4000] if resolved_objective else None,
        goals_snapshot=resolved_goals,
        exploitation_mode=normalized_mode,
        recon_approval_policy=resolved_recon_approval_policy,
        exploitation_requires_validation=bool(exploitation_requires_validation),
        lab_allow_llm_poc=bool(lab_allow_llm_poc),
        orchestration_mode=normalized_orchestration,
        max_tasks=resolved_max_tasks,
        allow_recon_loop=resolved_recon,
        created_by=actor_id,
    )
    _apply_snapshot(
        assessment,
        project,
        llm_budget=normalized_llm_budget,
        recon_approval_policy=resolved_recon_approval_policy,
        exploitation_requires_validation=bool(exploitation_requires_validation),
    )
    session.add(assessment)
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="assessment.created",
        entity_type="assessment",
        entity_id=assessment.id,
        project_id=None,
        assessment_id=assessment.id,
        after=assessment_snapshot(assessment),
    )
    if commit:
        session.commit()
    else:
        session.flush()
    return get_assessment(session, assessment.id)


def update_assessment_status(
    session: Session,
    assessment: Assessment,
    status: str,
    *,
    actor_id: str = "worker",
    error: str | None = None,
) -> Assessment:
    if status not in ASSESSMENT_STATUSES:
        raise ValidationError(
            f"Invalid assessment status '{status}'", code="invalid_assessment_status"
        )
    before = {"status": assessment.status}
    assessment.status = status
    now = utcnow()
    if status in ("queued", "running", "awaiting_approval") and assessment.started_at is None:
        assessment.started_at = now
    if status in ASSESSMENT_TERMINAL_STATUSES:
        assessment.finished_at = now
    assessment.updated_at = now
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="assessment.status_updated",
        entity_type="assessment",
        entity_id=assessment.id,
        project_id=assessment.project_id,
        assessment_id=assessment.id,
        before=before,
        after={"status": status, "error": error},
    )
    return assessment


def refresh_assessment_policy_snapshot(
    session: Session, project: AssessmentProject
) -> Assessment | None:
    """Refresh the latest active assessment policy snapshot after an approved scope change."""
    assessment = latest_assessment(session, project.id)
    if assessment is None:
        return None
    if assessment.status in ("completed", "cancelled", "failed"):
        return assessment
    session.flush()
    session.expire(project, ["authorization", "scope_rules"])
    _apply_snapshot(
        assessment,
        project,
        llm_budget=(assessment.config_snapshot or {}).get("llm_budget"),
        recon_approval_policy=assessment.recon_approval_policy,
        exploitation_requires_validation=bool(
            getattr(assessment, "exploitation_requires_validation", True)
        ),
    )
    assessment.updated_at = utcnow()
    session.flush()
    return assessment


def assessment_context_for(assessment: Assessment) -> AssessmentContext:
    config = assessment.config_snapshot or {}
    return AssessmentContext(
        assessment_id=assessment.id,
        project_id=assessment.project_id,
        authorization=assessment.authorization_snapshot,
        scope_rules=tuple(assessment.scope_snapshot or []),
        restrictions=dict(config.get("restrictions") or {}),
        exploitation_mode=assessment.exploitation_mode,
        recon_approval_policy=(
            assessment.recon_approval_policy
            or config.get("recon_approval_policy")
            or DEFAULT_RECON_APPROVAL_POLICY
        ),
        exploitation_requires_validation=bool(
            getattr(assessment, "exploitation_requires_validation", True)
        ),
        lab_allow_llm_poc=bool(getattr(assessment, "lab_allow_llm_poc", False)),
        objective=assessment.objective,
        goals=tuple(assessment.goals_snapshot or []),
    )


@contextmanager
def use_assessment(session: Session, assessment_id: str) -> Iterator[Assessment]:
    assessment = get_assessment(session, assessment_id)
    with use_assessment_context(assessment_context_for(assessment)):
        yield assessment


@contextmanager
def use_latest_assessment(
    session: Session, project_id: str, *, actor_id: str = "system"
) -> Iterator[Assessment]:
    project = session.scalars(
        select(AssessmentProject)
        .options(
            selectinload(AssessmentProject.authorization),
            selectinload(AssessmentProject.scope_rules),
        )
        .where(AssessmentProject.id == project_id)
        .execution_options(populate_existing=True)
    ).first()
    if project is None:
        raise NotFoundError(f"Project '{project_id}' not found")
    assessment = ensure_default_assessment(session, project, actor_id=actor_id)
    with use_assessment(session, assessment.id) as loaded:
        yield loaded


def effective_project(project: AssessmentProject) -> AssessmentProject | EffectiveProject:
    context = current_assessment_context()
    if context is None or context.project_id != project.id:
        return project
    authorization = None
    if context.authorization is not None:
        auth = context.authorization
        authorization = _AuthorizationView(
            id=str(auth.get("id") or ""),
            authorizer=str(auth.get("authorizer") or ""),
            approval_reference=str(auth.get("approval_reference") or ""),
            authorized_targets=list(auth.get("authorized_targets") or []),
            document_filename=auth.get("document_filename"),
            document_path=auth.get("document_path"),
            document_sha256=auth.get("document_sha256"),
        )
    rules = [
        _RuleView(
            id=str(rule.get("id") or ""),
            action=str(rule.get("action") or ""),
            target_type=str(rule.get("target_type") or ""),
            target_value=str(rule.get("target_value") or ""),
            ports=rule.get("ports"),
            protocols=rule.get("protocols"),
            methods=rule.get("methods"),
            max_rate_per_second=rule.get("max_rate_per_second"),
            max_concurrency=rule.get("max_concurrency"),
        )
        for rule in context.scope_rules
    ]
    return EffectiveProject(
        _project=project,
        authorization=authorization,
        scope_rules=rules,
        restrictions=dict(context.restrictions),
        exploitation_mode=context.exploitation_mode,
        recon_approval_policy=context.recon_approval_policy,
    )


_PROJECT_PATH_RE = re.compile(r"^/(?:api/|ui/)?projects/([^/]+)(?:/(.*))?$")
_ASSESSMENT_PATH_RE = re.compile(r"^/(?:api/|ui/)?assessments/([^/]+)")
_ENTITY_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"^/(?:api/|ui/)?agent-campaigns/([^/]+)", "AgentCampaign"),
    (r"^/(?:api/|ui/)?campaigns/([^/]+)", "AgentCampaign"),
    (r"^/(?:api/|ui/)?agent-sessions/([^/]+)", "AgentSession"),
    (r"^/(?:api/|ui/)?plans/([^/]+)", "AssessmentPlan"),
    (r"^/(?:api/|ui/)?loops/([^/]+)", "LoopRun"),
    (r"^/(?:api/)?jobs/([^/]+)", "Job"),
    (r"^/(?:api/|ui/)?approvals/([^/]+)", "ApprovalRequest"),
    (r"^/(?:api/|ui/)?reports/([^/]+)", "Report"),
    (r"^/(?:api/|ui/)?findings/([^/]+)", "Finding"),
    (r"^/(?:api/|ui/)?evidence/([^/]+)", "Evidence"),
    (r"^/(?:api/|ui/)?research/([^/]+)", "ResearchItem"),
    (r"^/(?:api/|ui/)?validation/([^/]+)", "ValidationRecord"),
    (r"^/(?:api/|ui/)?exploitation/(?:requests/)?([^/]+)", "ExploitationRequest"),
)
_CONFIG_PROJECT_SEGMENTS = {
    "authorization",
    "scope-rules",
    "members",
    "name",
    "delete",
    "assessments",
}


def resolve_context_for_path(
    session: Session, path: str, assessment_id: str | None = None
) -> AssessmentContext | None:
    clean = path.split("?", 1)[0]
    match = _ASSESSMENT_PATH_RE.match(clean)
    if match:
        assessment = session.get(Assessment, match.group(1))
        if assessment is not None:
            return assessment_context_for(assessment)
    project_match = _PROJECT_PATH_RE.match(clean)
    if project_match:
        project_id = project_match.group(1)
        rest = (project_match.group(2) or "").strip("/")
        if rest:
            if assessment_id:
                selected = session.get(Assessment, assessment_id)
                if selected is not None and selected.project_id == project_id:
                    return assessment_context_for(selected)
            parts = rest.split("/")
            if parts[0] in _CONFIG_PROJECT_SEGMENTS:
                return None
            if parts[0] == "exploitation" and len(parts) > 1 and parts[1] == "mode":
                return None
            project = session.get(AssessmentProject, project_id)
            if project is None:
                return None
            assessment = latest_assessment(session, project_id)
            if assessment is None:
                assessment = ensure_default_assessment(session, project)
                session.commit()
            return assessment_context_for(assessment)
        return None
    from broski.db import models as model_module

    for pattern, model_name in _ENTITY_PATTERNS:
        match = re.match(pattern, clean)
        if not match:
            continue
        model = getattr(model_module, model_name)
        entity = session.get(model, match.group(1))
        if entity is not None and getattr(entity, "assessment_id", None):
            assessment = session.get(Assessment, entity.assessment_id)
            if assessment is not None:
                return assessment_context_for(assessment)
        return None
    return None


_PLAN_TO_ASSESSMENT_STATUS = {
    "queued": "queued",
    "running": "running",
    "awaiting_approval": "awaiting_approval",
    "completed": "completed",
    "failed": "failed",
    "blocked": "failed",
    "cancelled": "cancelled",
}


def sync_assessment_from_plan(session: Session, plan: Any) -> None:
    assessment_id = getattr(plan, "assessment_id", None)
    if not assessment_id:
        return
    assessment = session.get(Assessment, assessment_id)
    if assessment is None or assessment.status in ("archived",):
        return
    target = _PLAN_TO_ASSESSMENT_STATUS.get(str(getattr(plan, "status", "")))
    if target is None or assessment.status == target:
        return
    now = utcnow()
    assessment.status = target
    if target in ("queued", "running", "awaiting_approval") and assessment.started_at is None:
        assessment.started_at = now
    if target in ASSESSMENT_TERMINAL_STATUSES:
        assessment.finished_at = now
    assessment.updated_at = now
    session.flush()


def runnable_assessment(
    session: Session, project_id: str, *, actor_id: str = "system"
) -> Assessment:
    from broski.db.models import AssessmentPlan

    latest = latest_assessment(session, project_id)
    if latest is None:
        return create_assessment(
            session,
            project_id=project_id,
            actor_id=actor_id,
            label="Initial assessment",
            status="draft",
        )
    plan_count = session.scalar(
        select(func.count())
        .select_from(AssessmentPlan)
        .where(AssessmentPlan.assessment_id == latest.id)
    )
    if latest.status == "draft" and not plan_count:
        return latest
    return create_assessment(
        session,
        project_id=project_id,
        actor_id=actor_id,
        label=f"Run {latest.run_number + 1}",
        status="draft",
    )


@contextmanager
def use_runnable_assessment(
    session: Session, project_id: str, *, actor_id: str = "system"
) -> Iterator[Assessment]:
    from broski.db.models import AssessmentPlan

    latest = latest_assessment(session, project_id)
    plan_count = 0
    if latest is not None:
        plan_count = int(
            session.scalar(
                select(func.count())
                .select_from(AssessmentPlan)
                .where(AssessmentPlan.assessment_id == latest.id)
            )
            or 0
        )
    created = latest is None or latest.status != "draft" or bool(plan_count)
    if created:
        assessment = create_assessment(
            session,
            project_id=project_id,
            actor_id=actor_id,
            label=f"Run {(latest.run_number if latest else 0) + 1}",
            status="draft",
        )
    else:
        assert latest is not None
        assessment = latest
    try:
        with use_assessment(session, assessment.id) as loaded:
            yield loaded
    except BaseException:
        if created:
            session.rollback()
            fresh = session.get(Assessment, assessment.id)
            if fresh is not None:
                remaining_plans = int(
                    session.scalar(
                        select(func.count())
                        .select_from(AssessmentPlan)
                        .where(AssessmentPlan.assessment_id == assessment.id)
                    )
                    or 0
                )
                if not remaining_plans:
                    session.delete(fresh)
                    session.commit()
        raise
