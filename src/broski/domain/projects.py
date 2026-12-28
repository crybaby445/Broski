"""Project, authorization, and scope-rule domain services."""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from broski.core.errors import (
    ConfirmationRequiredError,
    NotFoundError,
    ValidationError,
)
from broski.db.models import (
    PROJECT_STATUSES,
    SCOPE_RULE_ACTIONS,
    SCOPE_RULE_TARGET_TYPES,
    AssessmentProject,
    AuthorizationRecord,
    ScopeRule,
    utcnow,
)
from broski.domain import acl
from broski.domain.audit import record_audit_event
from broski.domain.policy import ALLOWED_AUTHORIZED_METHODS, PROHIBITED_METHODS
from broski.domain.scope import ScopeError, parse_pattern

ALLOWED_RESTRICTION_KEYS: frozenset[str] = frozenset(
    {
        "denied_methods",
        "max_steps",
        "max_runtime_minutes",
        "max_rate_per_second",
        "max_concurrency",
        "max_concurrent_plan_tasks",
    }
)
ALLOWED_PROTOCOLS: frozenset[str] = frozenset({"tcp", "udp", "icmp"})
EXPLOITATION_MODES: tuple[str, ...] = ("copilot", "auto")
MAX_DOCUMENT_BYTES = 10 * 1024 * 1024


def _to_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _clean_required(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValidationError(f"{field_name} cannot be empty", code="validation_error")
    return cleaned


def _clean_optional(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned or None


def _normalize_restrictions(value: dict[str, Any] | None) -> dict[str, Any]:
    if not value:
        return {}
    if not isinstance(value, dict):
        raise ValidationError("Restrictions must be an object", code="invalid_restrictions")
    unknown = set(value) - ALLOWED_RESTRICTION_KEYS
    if unknown:
        raise ValidationError(
            f"Unknown restriction keys: {sorted(unknown)}", code="invalid_restrictions"
        )

    normalized: dict[str, Any] = {}
    denied_methods = value.get("denied_methods")
    if denied_methods is not None:
        if not isinstance(denied_methods, list) or not all(
            isinstance(item, str) and item.strip() for item in denied_methods
        ):
            raise ValidationError(
                "denied_methods must be a list of non-empty strings",
                code="invalid_restrictions",
            )
        normalized["denied_methods"] = sorted(
            {item.strip().lower() for item in denied_methods}
        )

    for key in ("max_steps", "max_concurrency", "max_concurrent_plan_tasks"):
        if key in value:
            raw = value[key]
            if isinstance(raw, bool) or not isinstance(raw, int) or raw < 1:
                raise ValidationError(
                    f"Restriction '{key}' must be a positive integer",
                    code="invalid_restrictions",
                )
            normalized[key] = raw

    for key in ("max_runtime_minutes", "max_rate_per_second"):
        if key in value:
            raw = value[key]
            if (
                isinstance(raw, bool)
                or not isinstance(raw, int | float)
                or raw <= 0
            ):
                raise ValidationError(
                    f"Restriction '{key}' must be a positive number",
                    code="invalid_restrictions",
                )
            normalized[key] = float(raw)

    return normalized


def _normalize_schedule(
    start: datetime | None, end: datetime | None
) -> tuple[datetime | None, datetime | None]:
    normalized_start = _to_utc(start) if start is not None else None
    normalized_end = _to_utc(end) if end is not None else None
    if (
        normalized_start is not None
        and normalized_end is not None
        and normalized_end <= normalized_start
    ):
        raise ValidationError(
            "schedule_end must be after schedule_start", code="invalid_schedule"
        )
    return normalized_start, normalized_end


def _normalize_authorized_targets(targets: list[str]) -> list[str]:
    if not targets:
        raise ValidationError(
            "At least one authorized target is required", code="invalid_authorization"
        )
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in targets:
        if not isinstance(raw, str) or not raw.strip():
            raise ValidationError(
                "Authorized targets must be non-empty strings", code="invalid_authorization"
            )
        try:
            pattern = parse_pattern(raw)
        except ScopeError as exc:
            raise ValidationError(
                f"Invalid authorized target '{raw}': {exc}", code="invalid_authorization"
            ) from exc
        if pattern.value not in seen:
            seen.add(pattern.value)
            normalized.append(pattern.value)
    return normalized


def _normalize_ports(ports: list[int] | None) -> list[int] | None:
    if not ports:
        return None
    normalized: set[int] = set()
    for port in ports:
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            raise ValidationError(
                "Ports must be integers between 1 and 65535", code="invalid_scope_rule"
            )
        normalized.add(port)
    return sorted(normalized)


def _normalize_protocols(protocols: list[str] | None) -> list[str] | None:
    if not protocols:
        return None
    normalized: set[str] = set()
    for raw in protocols:
        if not isinstance(raw, str):
            raise ValidationError("Protocols must be strings", code="invalid_scope_rule")
        protocol = raw.strip().lower()
        if protocol not in ALLOWED_PROTOCOLS:
            raise ValidationError(
                f"Unsupported protocol '{raw}'; allowed: {sorted(ALLOWED_PROTOCOLS)}",
                code="invalid_scope_rule",
            )
        normalized.add(protocol)
    return sorted(normalized)


def _normalize_rule_methods(methods: list[str] | None) -> list[str] | None:
    if not methods:
        return None
    normalized: list[str] = []
    for raw in methods:
        method = raw.strip().lower() if isinstance(raw, str) else ""
        if method in PROHIBITED_METHODS or method not in ALLOWED_AUTHORIZED_METHODS:
            raise ValidationError(
                f"Method '{raw}' is not a supported scope method", code="invalid_scope_rule"
            )
        if method not in normalized:
            normalized.append(method)
    return normalized


def _normalize_rule_target(target_type: str, target_value: str) -> tuple[str, str]:
    if target_type not in SCOPE_RULE_TARGET_TYPES:
        raise ValidationError(
            f"Unsupported target_type '{target_type}'", code="invalid_scope_rule"
        )
    try:
        pattern = parse_pattern(target_value, target_type)
    except ScopeError as exc:
        raise ValidationError(str(exc), code="invalid_scope_rule") from exc
    return pattern.target_type, pattern.value


def _validate_positive_rate(value: float | None) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int | float) or value <= 0:
        raise ValidationError(
            "max_rate_per_second must be a positive number", code="invalid_scope_rule"
        )
    return float(value)


def _validate_positive_concurrency(value: int | None) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValidationError(
            "max_concurrency must be a positive integer", code="invalid_scope_rule"
        )
    return value


def _project_snapshot(project: AssessmentProject) -> dict[str, Any]:
    return {
        "id": project.id,
        "name": project.name,
        "client": project.client,
        "status": project.status,
        "owner_id": project.owner_id,
        "exploitation_mode": project.exploitation_mode,
        "restrictions": project.restrictions,
        "schedule_start": project.schedule_start.isoformat() if project.schedule_start else None,
        "schedule_end": project.schedule_end.isoformat() if project.schedule_end else None,
        "authorization_id": project.authorization.id if project.authorization else None,
    }


def _authorization_snapshot(authorization: AuthorizationRecord) -> dict[str, Any]:
    return {
        "id": authorization.id,
        "project_id": authorization.project_id,
        "authorizer": authorization.authorizer,
        "approval_reference": authorization.approval_reference,
        "authorized_targets": authorization.authorized_targets,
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
        "ports": rule.ports,
        "protocols": rule.protocols,
        "methods": rule.methods,
        "max_rate_per_second": rule.max_rate_per_second,
        "max_concurrency": rule.max_concurrency,
    }


def _load_project(session: Session, project_id: str) -> AssessmentProject:
    stmt = (
        select(AssessmentProject)
        .options(
            selectinload(AssessmentProject.authorization),
            selectinload(AssessmentProject.scope_rules),
        )
        .where(AssessmentProject.id == project_id)
        .execution_options(populate_existing=True)
    )
    project = session.scalars(stmt).first()
    if project is None:
        raise NotFoundError(f"Project '{project_id}' not found")
    return project


def get_project(session: Session, project_id: str) -> AssessmentProject:
    return _load_project(session, project_id)


def list_projects(session: Session) -> list[AssessmentProject]:
    stmt = (
        select(AssessmentProject)
        .options(
            selectinload(AssessmentProject.authorization),
            selectinload(AssessmentProject.scope_rules),
        )
        .order_by(AssessmentProject.created_at.desc())
    )
    return list(session.scalars(stmt))


def create_project(
    session: Session,
    *,
    actor_id: str,
    name: str,
    client: str | None = None,
    restrictions: dict[str, Any] | None = None,
    schedule_start: datetime | None = None,
    schedule_end: datetime | None = None,
    owner_id: str | None = None,
) -> AssessmentProject:
    normalized_start, normalized_end = _normalize_schedule(schedule_start, schedule_end)
    project = AssessmentProject(
        name=_clean_required(name, "name"),
        client=_clean_optional(client),
        status="draft",
        owner_id=_clean_optional(owner_id),
        restrictions=_normalize_restrictions(restrictions),
        schedule_start=normalized_start,
        schedule_end=normalized_end,
    )
    session.add(project)
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="project.created",
        entity_type="project",
        entity_id=project.id,
        project_id=project.id,
        after=_project_snapshot(project),
    )
    acl.ensure_creator_membership(
        session, project_id=project.id, actor_id=actor_id
    )
    session.commit()
    return _load_project(session, project.id)


def update_project(
    session: Session,
    *,
    actor_id: str,
    project_id: str,
    changes: dict[str, Any],
) -> AssessmentProject:
    allowed_fields = {
        "name",
        "client",
        "status",
        "restrictions",
        "schedule_start",
        "schedule_end",
        "owner_id",
    }
    unknown = set(changes) - allowed_fields
    if unknown:
        raise ValidationError(
            f"Unknown project fields: {sorted(unknown)}", code="invalid_project_update"
        )

    project = _load_project(session, project_id)
    before = _project_snapshot(project)

    normalized: dict[str, Any] = {}
    if "name" in changes:
        normalized["name"] = _clean_required(changes["name"], "name")
    if "client" in changes:
        normalized["client"] = _clean_optional(changes["client"])
    if "owner_id" in changes:
        normalized["owner_id"] = _clean_optional(changes["owner_id"])
    if "status" in changes:
        status = changes["status"]
        if status not in PROJECT_STATUSES:
            raise ValidationError(
                f"Invalid status '{status}'; allowed: {list(PROJECT_STATUSES)}",
                code="invalid_project_update",
            )
        normalized["status"] = status
    if "restrictions" in changes:
        normalized["restrictions"] = _normalize_restrictions(changes["restrictions"])

    start = changes.get("schedule_start", project.schedule_start)
    end = changes.get("schedule_end", project.schedule_end)
    normalized_start, normalized_end = _normalize_schedule(start, end)
    if "schedule_start" in changes:
        normalized["schedule_start"] = normalized_start
    if "schedule_end" in changes:
        normalized["schedule_end"] = normalized_end

    for field, value in normalized.items():
        setattr(project, field, value)
    project.updated_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="project.updated",
        entity_type="project",
        entity_id=project.id,
        project_id=project.id,
        before=before,
        after=_project_snapshot(project),
    )
    session.commit()
    return _load_project(session, project.id)


def set_exploitation_mode(
    session: Session,
    *,
    actor_id: str,
    project_id: str,
    mode: str,
    confirm: bool = False,
    reason: str | None = None,
) -> AssessmentProject:
    normalized = mode.strip().lower()
    if normalized not in EXPLOITATION_MODES:
        raise ValidationError(
            f"Invalid exploitation mode '{mode}'; allowed: {list(EXPLOITATION_MODES)}",
            code="invalid_exploitation_mode",
        )
    if normalized == "auto" and not confirm:
        raise ConfirmationRequiredError("auto-exploit mode enablement")
    project = _load_project(session, project_id)
    if project.exploitation_mode == normalized:
        return project
    before = _project_snapshot(project)
    project.exploitation_mode = normalized
    project.updated_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="project.exploitation_mode_changed",
        entity_type="project",
        entity_id=project.id,
        project_id=project.id,
        before=before,
        after=_project_snapshot(project),
        details={
            "mode": normalized,
            "reason": reason.strip() if reason and reason.strip() else None,
        },
    )
    session.commit()
    return _load_project(session, project.id)


def delete_project(
    session: Session,
    *,
    actor_id: str,
    project_id: str,
    confirm: bool,
) -> None:
    if not confirm:
        raise ConfirmationRequiredError("project deletion")
    project = _load_project(session, project_id)
    before = _project_snapshot(project)
    before["authorization"] = (
        _authorization_snapshot(project.authorization) if project.authorization else None
    )
    before["scope_rules"] = [_rule_snapshot(rule) for rule in project.scope_rules]
    session.delete(project)
    record_audit_event(
        session,
        actor_id=actor_id,
        action="project.deleted",
        entity_type="project",
        entity_id=project.id,
        project_id=project.id,
        before=before,
    )
    session.commit()


def set_authorization(
    session: Session,
    *,
    actor_id: str,
    project_id: str,
    authorizer: str,
    approval_reference: str,
    authorized_targets: list[str],
    confirm: bool = False,
    exploitation_mode: str | None = None,
    exploitation_mode_confirm: bool = False,
) -> AssessmentProject:
    project = _load_project(session, project_id)
    normalized_authorizer = _clean_required(authorizer, "authorizer")
    normalized_reference = _clean_required(approval_reference, "approval_reference")
    normalized_targets = _normalize_authorized_targets(authorized_targets)

    normalized_mode: str | None = None
    if exploitation_mode is not None:
        normalized_mode = exploitation_mode.strip().lower()
        if normalized_mode not in EXPLOITATION_MODES:
            raise ValidationError(
                f"Invalid exploitation mode '{exploitation_mode}'; "
                f"allowed: {list(EXPLOITATION_MODES)}",
                code="invalid_exploitation_mode",
            )
        if normalized_mode == "auto" and not exploitation_mode_confirm:
            raise ConfirmationRequiredError("auto-exploit mode enablement")

    existing = project.authorization
    if existing is not None and not confirm:
        raise ConfirmationRequiredError("replacing the authorization record")

    before = _authorization_snapshot(existing) if existing is not None else None
    if existing is None:
        authorization = AuthorizationRecord(
            project_id=project.id,
            authorizer=normalized_authorizer,
            approval_reference=normalized_reference,
            authorized_targets=normalized_targets,
        )
        project.authorization = authorization
        session.add(authorization)
        action = "authorization.created"
    else:
        authorization = existing
        authorization.authorizer = normalized_authorizer
        authorization.approval_reference = normalized_reference
        authorization.authorized_targets = normalized_targets
        authorization.document_filename = None
        authorization.document_path = None
        authorization.document_sha256 = None
        authorization.updated_at = utcnow()
        action = "authorization.replaced"

    project.updated_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action=action,
        entity_type="authorization",
        entity_id=authorization.id,
        project_id=project.id,
        before=before,
        after=_authorization_snapshot(authorization),
    )
    session.commit()
    if normalized_mode is not None:
        set_exploitation_mode(
            session,
            actor_id=actor_id,
            project_id=project_id,
            mode=normalized_mode,
            confirm=exploitation_mode_confirm,
            reason="Set during authorization",
        )
    return _load_project(session, project.id)


def upload_authorization_document(
    session: Session,
    *,
    actor_id: str,
    project_id: str,
    data_dir: Path,
    filename: str,
    content: bytes,
    max_size: int = MAX_DOCUMENT_BYTES,
) -> AssessmentProject:
    project = _load_project(session, project_id)
    authorization = project.authorization
    if authorization is None:
        raise ValidationError(
            "Create the authorization record before uploading a document",
            code="missing_authorization",
        )
    if not content:
        raise ValidationError("Uploaded document is empty", code="invalid_document")
    if len(content) > max_size:
        raise ValidationError(
            f"Uploaded document exceeds maximum size of {max_size} bytes",
            code="invalid_document",
        )

    raw_name = Path(filename or "authorization").name.strip()
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", raw_name).strip("._") or "authorization"
    digest = hashlib.sha256(content).hexdigest()
    relative_path = (
        Path("artifacts")
        / "projects"
        / project.id
        / "authorization"
        / f"{uuid4().hex}-{safe_name}"
    )
    destination = data_dir / relative_path
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(content)

    before = _authorization_snapshot(authorization)
    authorization.document_filename = safe_name
    authorization.document_path = relative_path.as_posix()
    authorization.document_sha256 = digest
    authorization.updated_at = utcnow()
    project.updated_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="authorization.document_uploaded",
        entity_type="authorization",
        entity_id=authorization.id,
        project_id=project.id,
        before=before,
        after=_authorization_snapshot(authorization),
        details={
            "filename": safe_name,
            "size": len(content),
            "sha256": digest,
            "path": relative_path.as_posix(),
        },
    )
    session.commit()
    return _load_project(session, project.id)


def add_scope_rule(
    session: Session,
    *,
    actor_id: str,
    project_id: str,
    action: str,
    target_type: str,
    target_value: str,
    ports: list[int] | None = None,
    protocols: list[str] | None = None,
    methods: list[str] | None = None,
    max_rate_per_second: float | None = None,
    max_concurrency: int | None = None,
    confirm: bool = False,
) -> ScopeRule:
    if not confirm:
        raise ConfirmationRequiredError("scope rule changes")
    if action not in SCOPE_RULE_ACTIONS:
        raise ValidationError(
            f"Action must be one of {list(SCOPE_RULE_ACTIONS)}", code="invalid_scope_rule"
        )
    normalized_type, normalized_value = _normalize_rule_target(target_type, target_value)
    normalized_ports = _normalize_ports(ports)
    normalized_protocols = _normalize_protocols(protocols)
    normalized_methods = _normalize_rule_methods(methods)
    normalized_rate = _validate_positive_rate(max_rate_per_second)
    normalized_concurrency = _validate_positive_concurrency(max_concurrency)

    project = _load_project(session, project_id)
    rule = ScopeRule(
        project_id=project.id,
        action=action,
        target_type=normalized_type,
        target_value=normalized_value,
        ports=normalized_ports,
        protocols=normalized_protocols,
        methods=normalized_methods,
        max_rate_per_second=normalized_rate,
        max_concurrency=normalized_concurrency,
    )
    session.add(rule)
    project.updated_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="scope_rule.created",
        entity_type="scope_rule",
        entity_id=rule.id,
        project_id=project.id,
        after=_rule_snapshot(rule),
    )
    session.commit()
    session.refresh(rule)
    return rule


def _load_scope_rule(session: Session, project_id: str, rule_id: str) -> ScopeRule:
    stmt = select(ScopeRule).where(
        ScopeRule.id == rule_id, ScopeRule.project_id == project_id
    )
    rule = session.scalars(stmt).first()
    if rule is None:
        raise NotFoundError(f"Scope rule '{rule_id}' not found")
    return rule


def update_scope_rule(
    session: Session,
    *,
    actor_id: str,
    project_id: str,
    rule_id: str,
    action: str,
    target_type: str,
    target_value: str,
    ports: list[int] | None = None,
    protocols: list[str] | None = None,
    methods: list[str] | None = None,
    max_rate_per_second: float | None = None,
    max_concurrency: int | None = None,
    confirm: bool = False,
) -> ScopeRule:
    if not confirm:
        raise ConfirmationRequiredError("scope rule changes")
    if action not in SCOPE_RULE_ACTIONS:
        raise ValidationError(
            f"Action must be one of {list(SCOPE_RULE_ACTIONS)}", code="invalid_scope_rule"
        )
    rule = _load_scope_rule(session, project_id, rule_id)
    normalized_type, normalized_value = _normalize_rule_target(target_type, target_value)
    before = _rule_snapshot(rule)

    rule.action = action
    rule.target_type = normalized_type
    rule.target_value = normalized_value
    rule.ports = _normalize_ports(ports)
    rule.protocols = _normalize_protocols(protocols)
    rule.methods = _normalize_rule_methods(methods)
    rule.max_rate_per_second = _validate_positive_rate(max_rate_per_second)
    rule.max_concurrency = _validate_positive_concurrency(max_concurrency)
    rule.updated_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="scope_rule.updated",
        entity_type="scope_rule",
        entity_id=rule.id,
        project_id=project_id,
        before=before,
        after=_rule_snapshot(rule),
    )
    session.commit()
    session.refresh(rule)
    return rule


def delete_scope_rule(
    session: Session,
    *,
    actor_id: str,
    project_id: str,
    rule_id: str,
    confirm: bool,
) -> None:
    if not confirm:
        raise ConfirmationRequiredError("scope rule changes")
    rule = _load_scope_rule(session, project_id, rule_id)
    before = _rule_snapshot(rule)
    session.delete(rule)
    record_audit_event(
        session,
        actor_id=actor_id,
        action="scope_rule.deleted",
        entity_type="scope_rule",
        entity_id=rule.id,
        project_id=project_id,
        before=before,
    )
    session.commit()
