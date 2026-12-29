"""Per-project access control lists and path/project resolution."""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from broski.core.errors import BroskiError, NotFoundError, ValidationError
from broski.db.models import (
    AgentCampaign,
    AgentSession,
    ApprovalRequest,
    Assessment,
    AssessmentPlan,
    AssessmentProject,
    Evidence,
    ExploitationRequest,
    Finding,
    Job,
    LoopRun,
    ProjectMember,
    Report,
    ResearchItem,
    User,
    ValidationRecord,
)
from broski.domain import users as users_service
from broski.domain.audit import record_audit_event

PROJECT_MEMBER_ROLES = ("operator", "viewer")
_ENTITY_ID_PATTERNS: tuple[tuple[re.Pattern[str], Any], ...] = (
    (re.compile(r"^/(?:api/|ui/)?agent-campaigns/([^/]+)"), AgentCampaign),
    (re.compile(r"^/(?:api/|ui/)?campaigns/([^/]+)"), AgentCampaign),
    (re.compile(r"^/(?:api/|ui/)?agent-sessions/([^/]+)"), AgentSession),
    (re.compile(r"^/(?:api/|ui/)?plans/([^/]+)"), AssessmentPlan),
    (re.compile(r"^/(?:api/|ui/)?loops/([^/]+)"), LoopRun),
    (re.compile(r"^/(?:api/)?jobs/([^/]+)"), Job),
    (re.compile(r"^/(?:api/|ui/)?approvals/([^/]+)"), ApprovalRequest),
    (re.compile(r"^/(?:api/|ui/)?reports/([^/]+)"), Report),
    (re.compile(r"^/(?:api/|ui/)?findings/([^/]+)"), Finding),
    (re.compile(r"^/(?:api/|ui/)?evidence/([^/]+)"), Evidence),
    (re.compile(r"^/(?:api/|ui/)?research/([^/]+)"), ResearchItem),
    (re.compile(r"^/(?:api/|ui/)?validation/([^/]+)"), ValidationRecord),
    (
        re.compile(r"^/(?:api/|ui/)?exploitation/(?:requests/)?([^/]+)"),
        ExploitationRequest,
    ),
)
_PROJECT_PATH_PATTERN = re.compile(r"^/(?:api/|ui/)?projects/([^/]+)")
_ASSESSMENT_PATH_PATTERN = re.compile(r"^/(?:api/|ui/)?assessments/([^/]+)")


def resolve_project_id_for_path(session: Session, path: str) -> str | None:
    clean_path = path.split("?", 1)[0]
    direct = _PROJECT_PATH_PATTERN.match(clean_path)
    if direct:
        return direct.group(1)
    assessment_match = _ASSESSMENT_PATH_PATTERN.match(clean_path)
    if assessment_match:
        assessment = session.get(Assessment, assessment_match.group(1))
        if assessment is None:
            return None
        return str(assessment.project_id)
    for pattern, model in _ENTITY_ID_PATTERNS:
        match = pattern.match(clean_path)
        if not match:
            continue
        entity = session.get(model, match.group(1))
        if entity is None:
            return None
        project_id = getattr(entity, "project_id", None)
        return str(project_id) if project_id else None
    return None


def effective_project_role(
    session: Session, project_id: str, auth: Any
) -> str | None:
    if auth is None:
        return None
    if not getattr(auth, "auth_enabled", False) or auth.role == "admin":
        return "admin"
    if auth.user_id is None:
        return None
    member = session.scalars(
        select(ProjectMember).where(
            ProjectMember.project_id == project_id,
            ProjectMember.user_id == auth.user_id,
        )
    ).first()
    if member is None:
        return None
    if auth.role == "viewer" or member.role == "viewer":
        return "viewer"
    return "operator"


def accessible_project_ids(session: Session, auth: Any) -> set[str] | None:
    if auth is None or not getattr(auth, "auth_enabled", False) or auth.role == "admin":
        return None
    if auth.user_id is None:
        return set()
    return set(
        session.scalars(
            select(ProjectMember.project_id).where(
                ProjectMember.user_id == auth.user_id
            )
        )
    )


def filter_accessible_projects(
    session: Session, projects: list[AssessmentProject], auth: Any
) -> list[AssessmentProject]:
    allowed = accessible_project_ids(session, auth)
    if allowed is None:
        return projects
    return [project for project in projects if project.id in allowed]


def project_snapshot(member: ProjectMember) -> dict[str, Any]:
    return {
        "id": member.id,
        "project_id": member.project_id,
        "user_id": member.user_id,
        "username": member.username,
        "role": member.role,
    }


def list_project_members(session: Session, project_id: str) -> list[ProjectMember]:
    return list(
        session.scalars(
            select(ProjectMember)
            .options(selectinload(ProjectMember.user))
            .where(ProjectMember.project_id == project_id)
            .order_by(ProjectMember.created_at)
        )
    )


def get_project_member(
    session: Session, *, project_id: str, member_id: str
) -> ProjectMember:
    member = session.scalars(
        select(ProjectMember)
        .options(selectinload(ProjectMember.user))
        .where(
            ProjectMember.id == member_id,
            ProjectMember.project_id == project_id,
        )
    ).first()
    if member is None:
        raise NotFoundError(f"Project membership '{member_id}' not found")
    return member


def _normalize_member_role(role: str) -> str:
    cleaned = role.strip().lower()
    if cleaned not in PROJECT_MEMBER_ROLES:
        raise ValidationError(
            f"role must be one of {list(PROJECT_MEMBER_ROLES)}",
            code="invalid_project_role",
        )
    return cleaned


def ensure_creator_membership(
    session: Session, *, project_id: str, actor_id: str
) -> ProjectMember | None:
    user = users_service.get_user_by_username(session, actor_id)
    if user is None or not user.active:
        return None
    existing = session.scalars(
        select(ProjectMember).where(
            ProjectMember.project_id == project_id,
            ProjectMember.user_id == user.id,
        )
    ).first()
    if existing is not None:
        return existing
    member = ProjectMember(
        project_id=project_id,
        user_id=user.id,
        role="operator",
        created_by=actor_id,
    )
    session.add(member)
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="project.member_added",
        entity_type="project_member",
        entity_id=member.id,
        project_id=project_id,
        details={**project_snapshot(member), "reason": "project_creator"},
    )
    return member


def add_project_member(
    session: Session,
    *,
    actor_id: str,
    project_id: str,
    role: str = "operator",
    user_id: str | None = None,
    username: str | None = None,
) -> ProjectMember:
    normalized_role = _normalize_member_role(role)
    user: User | None = None
    if user_id:
        user = users_service.get_user(session, user_id)
    elif username:
        user = users_service.get_user_by_username(session, username)
        if user is None:
            raise NotFoundError(f"User '{username.strip()}' not found")
    else:
        raise ValidationError(
            "Provide user_id or username", code="invalid_project_member"
        )
    if not user.active:
        raise ValidationError(
            f"User '{user.username}' is inactive", code="invalid_project_member"
        )
    existing = session.scalars(
        select(ProjectMember).where(
            ProjectMember.project_id == project_id,
            ProjectMember.user_id == user.id,
        )
    ).first()
    if existing is not None:
        raise BroskiError(
            f"User '{user.username}' is already a project member",
            code="project_member_exists",
            status_code=409,
        )
    member = ProjectMember(
        project_id=project_id,
        user_id=user.id,
        role=normalized_role,
        created_by=actor_id,
    )
    session.add(member)
    session.flush()
    session.refresh(member)
    record_audit_event(
        session,
        actor_id=actor_id,
        action="project.member_added",
        entity_type="project_member",
        entity_id=member.id,
        project_id=project_id,
        details=project_snapshot(member),
    )
    session.commit()
    return get_project_member(session, project_id=project_id, member_id=member.id)


def update_project_member(
    session: Session,
    *,
    actor_id: str,
    project_id: str,
    member_id: str,
    role: str,
) -> ProjectMember:
    member = get_project_member(session, project_id=project_id, member_id=member_id)
    normalized_role = _normalize_member_role(role)
    member.role = normalized_role
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="project.member_updated",
        entity_type="project_member",
        entity_id=member.id,
        project_id=project_id,
        details=project_snapshot(member),
    )
    session.commit()
    return get_project_member(session, project_id=project_id, member_id=member_id)


def remove_project_member(
    session: Session, *, actor_id: str, project_id: str, member_id: str
) -> None:
    member = get_project_member(session, project_id=project_id, member_id=member_id)
    details = project_snapshot(member)
    session.delete(member)
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="project.member_removed",
        entity_type="project_member",
        entity_id=member_id,
        project_id=project_id,
        details=details,
    )
    session.commit()
