"""Project, authorization, and scope-rule domain services."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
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
from broski.domain.recon_approval import RECON_APPROVAL_POLICIES
from broski.domain.scope import ScopeError, parse_pattern

DEFAULT_PROJECT_GOAL = "Perform an authorized security assessment of the configured targets."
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
        normalized["denied_methods"] = sorted({item.strip().lower() for item in denied_methods})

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
            if isinstance(raw, bool) or not isinstance(raw, int | float) or raw <= 0:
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
        raise ValidationError("schedule_end must be after schedule_start", code="invalid_schedule")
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
        raise ValidationError(f"Unsupported target_type '{target_type}'", code="invalid_scope_rule")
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
        "description": project.description,
        "goal": project.goal,
        "default_max_tasks": project.default_max_tasks,
        "default_allow_recon_loop": project.default_allow_recon_loop,
        "default_orchestration_mode": project.default_orchestration_mode,
        "default_recon_approval_policy": project.default_recon_approval_policy,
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


def _normalize_goal(value: Any, *, required: bool = False) -> str:
    if value is None:
        cleaned = ""
    elif isinstance(value, str):
        cleaned = value.strip()
    else:
        raise ValidationError("goal must be a string", code="invalid_goal")
    if not cleaned:
        if required:
            raise ValidationError("goal is required", code="invalid_goal")
        return DEFAULT_PROJECT_GOAL
    return cleaned[:4000]


def derive_target_url_fields(raw_url: str) -> dict[str, Any]:
    raw_values = [part.strip() for part in raw_url.replace("\n", ",").split(",") if part.strip()]
    if not raw_values:
        raise ValidationError("target_url cannot be empty", code="invalid_target_url")
    derived_items: list[dict[str, Any]] = []
    for raw in raw_values:
        value = raw
        if "://" not in value:
            value = f"http://{value}"
        try:
            parts = urlsplit(value)
            host = parts.hostname
            port = parts.port
        except ValueError as exc:
            raise ValidationError(f"Invalid target URL: {raw}", code="invalid_target_url") from exc
        if not host:
            raise ValidationError(f"Target URL has no host: {raw}", code="invalid_target_url")
        scheme = (parts.scheme or "http").lower()
        if scheme not in ("http", "https"):
            raise ValidationError(
                "target_url scheme must be http or https",
                code="invalid_target_url",
            )
        if port is None:
            port = 443 if scheme == "https" else 80
        if not 1 <= port <= 65535:
            raise ValidationError("target_url port is out of range", code="invalid_target_url")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            derived_items.append(
                {
                    "target_type": "domain",
                    "target_value": host.lower().rstrip("."),
                    "ports": [port],
                    "protocols": ["tcp"],
                    "authorized_target": host.lower().rstrip("."),
                    "url": value,
                }
            )
        else:
            prefix = 32 if ip.version == 4 else 128
            derived_items.append(
                {
                    "target_type": "ip",
                    "target_value": str(ip),
                    "ports": [port],
                    "protocols": ["tcp"],
                    "authorized_target": f"{ip}/{prefix}",
                    "url": value,
                }
            )
    first = derived_items[0]
    authorized_targets: list[str] = []
    ports: list[int] = []
    for item in derived_items:
        if item["authorized_target"] not in authorized_targets:
            authorized_targets.append(item["authorized_target"])
        for port in item["ports"]:
            if port not in ports:
                ports.append(port)
    return {
        "target_type": first["target_type"],
        "target_value": first["target_value"],
        "ports": ports,
        "protocols": ["tcp"],
        "authorized_targets": authorized_targets,
        "url": first["url"],
        "urls": [item["url"] for item in derived_items],
    }


def _authorization_covers_scope(authorized_targets: list[str], scope_rule: dict[str, Any]) -> bool:
    from broski.domain.scope import ScopeError, parse_pattern

    try:
        scope = parse_pattern(str(scope_rule["target_value"]), str(scope_rule["target_type"]))
        auth_patterns = [parse_pattern(target) for target in authorized_targets]
    except ScopeError:
        return False
    for auth in auth_patterns:
        if scope.target_type == "ip" and scope.ip is not None:
            if auth.ip is not None and auth.ip == scope.ip:
                return True
            if auth.network is not None and scope.ip in auth.network:
                return True
            if auth.domain is not None and auth.domain == str(scope.ip):
                return True
        elif scope.target_type == "cidr" and scope.network is not None:
            if (
                auth.network is not None
                and scope.network.version == auth.network.version
                and scope.network.subnet_of(auth.network)  # type: ignore[arg-type]
            ):
                return True
            if (
                auth.ip is not None
                and scope.network.num_addresses == 1
                and auth.ip in scope.network
            ):
                return True
        elif scope.target_type == "domain" and scope.domain is not None and auth.domain is not None:
            if auth.domain == scope.domain:
                return True
            if auth.wildcard and scope.domain.endswith("." + auth.domain):
                return True
    return False


def preflight_template_setup(
    *,
    authorizer: str | None = None,
    approval_reference: str | None = None,
    authorized_targets: list[str] | None = None,
    target_type: str | None = None,
    target_value: str | None = None,
    ports: list[int] | None = None,
    protocols: list[str] | None = None,
    methods: list[str] | None = None,
    exploitation_mode: str | None = None,
    exploitation_mode_confirm: bool = False,
    default_max_tasks: int | None = None,
) -> dict[str, Any]:
    errors: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    normalized_auth: dict[str, Any] | None = None
    normalized_scope: dict[str, Any] | None = None
    has_auth_inputs = any([authorizer, approval_reference, *(authorized_targets or [])])
    has_scope_inputs = any([target_type, target_value, ports, protocols, methods])
    if has_auth_inputs or not has_scope_inputs:
        try:
            clean_authorizer = (authorizer or "").strip()
            clean_reference = (approval_reference or "").strip()
            if not clean_authorizer:
                raise ValidationError("authorizer is required", code="invalid_authorization")
            targets = _normalize_authorized_targets(list(authorized_targets or []))
            normalized_auth = {
                "authorizer": clean_authorizer,
                "approval_reference": clean_reference,
                "authorized_targets": targets,
            }
        except ValidationError as exc:
            if has_auth_inputs:
                errors.append({"code": exc.code, "message": exc.message})
            else:
                warnings.append(
                    {
                        "code": "missing_authorization",
                        "message": "Authorization is not configured yet.",
                    }
                )
    else:
        warnings.append(
            {
                "code": "missing_authorization",
                "message": "Authorization is not configured yet.",
            }
        )
    if has_scope_inputs:
        try:
            normalized_type, normalized_value = _normalize_rule_target(
                target_type or "", target_value or ""
            )
            normalized_ports = _normalize_ports(ports)
            normalized_protocols = _normalize_protocols(protocols)
            normalized_methods = _normalize_rule_methods(methods)
            normalized_scope = {
                "action": "allow",
                "target_type": normalized_type,
                "target_value": normalized_value,
                "ports": normalized_ports,
                "protocols": normalized_protocols,
                "methods": normalized_methods,
            }
        except ValidationError as exc:
            errors.append({"code": exc.code, "message": exc.message})
    else:
        warnings.append(
            {
                "code": "missing_scope",
                "message": "No allow scope rule is configured yet.",
            }
        )
    if (
        normalized_auth is not None
        and normalized_scope is not None
        and not _authorization_covers_scope(normalized_auth["authorized_targets"], normalized_scope)
    ):
        errors.append(
            {
                "code": "authorization_target_mismatch",
                "message": "Authorized targets do not cover the allow scope target.",
            }
        )
    if exploitation_mode is not None:
        mode = exploitation_mode.strip().lower()
        if mode not in EXPLOITATION_MODES:
            errors.append(
                {
                    "code": "invalid_exploitation_mode",
                    "message": f"Invalid exploitation mode '{exploitation_mode}'.",
                }
            )
        elif mode == "auto" and not exploitation_mode_confirm:
            errors.append(
                {
                    "code": "confirmation_required",
                    "message": "Auto-exploit requires explicit confirmation.",
                }
            )
    if default_max_tasks is not None and (
        isinstance(default_max_tasks, bool)
        or not isinstance(default_max_tasks, int)
        or not 1 <= default_max_tasks <= 12
    ):
        errors.append(
            {
                "code": "invalid_project_defaults",
                "message": "default_max_tasks must be between 1 and 12.",
            }
        )
    return {
        "passed": not errors,
        "errors": errors,
        "warnings": warnings,
        "authorization": normalized_auth,
        "scope_rule": normalized_scope,
        "ready_to_start": (
            not errors and normalized_auth is not None and normalized_scope is not None
        ),
    }


def _refresh_initial_assessment(session: Session, project: AssessmentProject) -> None:
    from broski.domain import assessments as assessments_service

    assessment = assessments_service.refresh_draft_assessment_snapshot(session, project)
    if assessment is not None and assessment.status != "draft":
        assessments_service.refresh_assessment_policy_snapshot(session, project)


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
    description: str | None = None,
    goal: str | None = None,
    default_max_tasks: int = 12,
    default_allow_recon_loop: bool = True,
    default_orchestration_mode: str = "autonomous",
    default_recon_approval_policy: str = "auto",
) -> AssessmentProject:
    normalized_start, normalized_end = _normalize_schedule(schedule_start, schedule_end)
    if (
        isinstance(default_max_tasks, bool)
        or not isinstance(default_max_tasks, int)
        or not 1 <= default_max_tasks <= 12
    ):
        raise ValidationError(
            "default_max_tasks must be between 1 and 12", code="invalid_project_defaults"
        )
    normalized_orchestration = (default_orchestration_mode or "autonomous").strip().lower()
    if normalized_orchestration not in ("standard", "autonomous"):
        raise ValidationError(
            "default_orchestration_mode must be standard or autonomous",
            code="invalid_project_defaults",
        )
    normalized_recon_policy = (default_recon_approval_policy or "auto").strip().lower()
    if normalized_recon_policy not in RECON_APPROVAL_POLICIES:
        raise ValidationError(
            f"default_recon_approval_policy must be one of {list(RECON_APPROVAL_POLICIES)}",
            code="invalid_project_defaults",
        )
    project = AssessmentProject(
        name=_clean_required(name, "name"),
        client=_clean_optional(client),
        status="draft",
        owner_id=_clean_optional(owner_id),
        restrictions=_normalize_restrictions(restrictions),
        schedule_start=normalized_start,
        schedule_end=normalized_end,
        description=_clean_optional(description),
        goal=_normalize_goal(goal) if goal is not None else DEFAULT_PROJECT_GOAL,
        default_max_tasks=default_max_tasks,
        default_allow_recon_loop=bool(default_allow_recon_loop),
        default_orchestration_mode=normalized_orchestration,
        default_recon_approval_policy=normalized_recon_policy,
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
    acl.ensure_creator_membership(session, project_id=project.id, actor_id=actor_id)
    from broski.domain import assessments as assessments_service

    assessments_service.create_assessment(
        session,
        project_id=project.id,
        actor_id=actor_id,
        label="Initial assessment",
        status="draft",
        commit=False,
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
        "description",
        "goal",
        "default_max_tasks",
        "default_allow_recon_loop",
        "default_orchestration_mode",
        "default_recon_approval_policy",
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
    if "description" in changes:
        normalized["description"] = _clean_optional(changes["description"])
    if "goal" in changes:
        normalized["goal"] = _normalize_goal(changes["goal"], required=True)
    if "default_max_tasks" in changes:
        value = changes["default_max_tasks"]
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 12:
            raise ValidationError(
                "default_max_tasks must be between 1 and 12",
                code="invalid_project_update",
            )
        normalized["default_max_tasks"] = value
    if "default_allow_recon_loop" in changes:
        normalized["default_allow_recon_loop"] = bool(changes["default_allow_recon_loop"])
    if "default_orchestration_mode" in changes:
        mode = str(changes["default_orchestration_mode"]).strip().lower()
        if mode not in ("standard", "autonomous"):
            raise ValidationError(
                "default_orchestration_mode must be standard or autonomous",
                code="invalid_project_defaults",
            )
        normalized["default_orchestration_mode"] = mode
    if "default_recon_approval_policy" in changes:
        policy = str(changes["default_recon_approval_policy"]).strip().lower()
        if policy not in RECON_APPROVAL_POLICIES:
            raise ValidationError(
                f"default_recon_approval_policy must be one of {list(RECON_APPROVAL_POLICIES)}",
                code="invalid_project_update",
            )
        normalized["default_recon_approval_policy"] = policy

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
    _refresh_initial_assessment(session, project)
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
    _refresh_initial_assessment(session, project)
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
    approval_reference: str = "",
    authorized_targets: list[str] | None = None,
    confirm: bool = False,
    exploitation_mode: str | None = None,
    exploitation_mode_confirm: bool = False,
) -> AssessmentProject:
    project = _load_project(session, project_id)
    normalized_authorizer = _clean_required(authorizer, "authorizer")
    normalized_reference = (approval_reference or "").strip()[:200]
    normalized_targets = _normalize_authorized_targets(authorized_targets or [])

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
    _refresh_initial_assessment(session, project)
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
        Path("artifacts") / "projects" / project.id / "authorization" / f"{uuid4().hex}-{safe_name}"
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
    _refresh_initial_assessment(session, project)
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
    _refresh_initial_assessment(session, project)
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
    stmt = select(ScopeRule).where(ScopeRule.id == rule_id, ScopeRule.project_id == project_id)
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
    project = _load_project(session, project_id)
    _refresh_initial_assessment(session, project)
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
    session.flush()
    project = _load_project(session, project_id)
    _refresh_initial_assessment(session, project)
    from broski.db.models import AssessmentPlan
    from broski.domain import plans as plans_service

    active_plans = list(
        session.scalars(
            select(AssessmentPlan).where(
                AssessmentPlan.project_id == project_id,
                AssessmentPlan.status.notin_(("completed", "failed", "blocked", "cancelled")),
            )
        )
    )
    for plan in active_plans:
        try:
            plans_service.cancel_plan(session, plan_id=plan.id, actor_id=actor_id)
        except Exception:
            continue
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


def clone_project(
    session: Session,
    *,
    actor_id: str,
    project_id: str,
    name: str | None = None,
) -> AssessmentProject:
    source = _load_project(session, project_id)
    clone_name = _clean_required(name or f"Copy of {source.name}", "name")
    clone = create_project(
        session,
        actor_id=actor_id,
        name=clone_name,
        client=source.client,
        restrictions=dict(source.restrictions or {}),
        schedule_start=source.schedule_start,
        schedule_end=source.schedule_end,
        owner_id=source.owner_id,
        description=source.description,
        goal=source.goal,
        default_max_tasks=source.default_max_tasks,
        default_allow_recon_loop=source.default_allow_recon_loop,
        default_orchestration_mode=source.default_orchestration_mode,
        default_recon_approval_policy=source.default_recon_approval_policy,
    )
    if source.authorization is not None:
        set_authorization(
            session,
            actor_id=actor_id,
            project_id=clone.id,
            authorizer=source.authorization.authorizer,
            approval_reference=source.authorization.approval_reference,
            authorized_targets=list(source.authorization.authorized_targets or []),
            confirm=True,
            exploitation_mode=source.exploitation_mode,
            exploitation_mode_confirm=source.exploitation_mode == "auto",
        )
    elif source.exploitation_mode == "auto":
        set_exploitation_mode(
            session,
            actor_id=actor_id,
            project_id=clone.id,
            mode="auto",
            confirm=True,
            reason="Cloned from source template",
        )
    for rule in source.scope_rules:
        add_scope_rule(
            session,
            actor_id=actor_id,
            project_id=clone.id,
            action=rule.action,
            target_type=rule.target_type,
            target_value=rule.target_value,
            ports=list(rule.ports) if rule.ports is not None else None,
            protocols=list(rule.protocols) if rule.protocols is not None else None,
            methods=list(rule.methods) if rule.methods is not None else None,
            max_rate_per_second=rule.max_rate_per_second,
            max_concurrency=rule.max_concurrency,
            confirm=True,
        )
    from broski.db.models import ProjectMember

    source_members = list(
        session.scalars(select(ProjectMember).where(ProjectMember.project_id == source.id))
    )
    for member in source_members:
        exists = session.scalars(
            select(ProjectMember).where(
                ProjectMember.project_id == clone.id,
                ProjectMember.user_id == member.user_id,
            )
        ).first()
        if exists is not None:
            continue
        session.add(
            ProjectMember(
                project_id=clone.id,
                user_id=member.user_id,
                role=member.role,
                created_by=actor_id,
            )
        )
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="project.cloned",
        entity_type="project",
        entity_id=clone.id,
        project_id=clone.id,
        details={"source_project_id": source.id, "name": clone.name},
    )
    session.commit()
    return _load_project(session, clone.id)
