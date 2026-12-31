"""Approval-gated scope expansion requests for newly discovered targets."""

from __future__ import annotations

import ipaddress
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.core.errors import NotFoundError, ValidationError
from broski.db.models import ReconLead, utcnow
from broski.domain import projects as project_service
from broski.domain.audit import record_audit_event


def _target_type(target: str) -> str:
    try:
        ipaddress.ip_network(target, strict=False)
    except ValueError:
        return "domain"
    return "cidr" if "/" in target else "ip"


def _snapshot(lead: ReconLead) -> dict[str, Any]:
    return {
        "id": lead.id,
        "project_id": lead.project_id,
        "target": lead.value,
        "status": lead.status,
        "details": dict(lead.details or {}),
        "first_seen": lead.first_seen.isoformat() if lead.first_seen else None,
    }


def list_target_requests(session: Session, *, project_id: str) -> list[dict[str, Any]]:
    leads = session.scalars(
        select(ReconLead)
        .where(
            ReconLead.project_id == project_id,
            ReconLead.kind == "target_request",
        )
        .order_by(ReconLead.first_seen.desc())
    ).all()
    return [_snapshot(lead) for lead in leads]


def propose_if_out_of_scope(
    session: Session,
    *,
    actor_id: str,
    project_id: str,
    target: str | None,
    port: int | None = None,
    protocol: str | None = None,
    rationale: str = "",
    evidence_ids: list[str] | None = None,
) -> dict[str, Any] | None:
    """Queue a target request only when policy says the host is not authorized."""
    from broski.domain.policy import PolicyEngine

    clean = (target or "").strip()
    if not clean:
        return None
    project = project_service.get_project(session, project_id)
    decision = PolicyEngine().evaluate_target(
        project,
        target=clean,
        method="http_get",
        port=port or 80,
        protocol=protocol or "tcp",
    )
    if decision.allowed:
        return None
    if decision.code not in (
        "target_out_of_scope",
        "target_outside_authorization",
        "target_special_not_explicitly_scoped",
    ):
        return None
    try:
        return propose_target_request(
            session,
            actor_id=actor_id,
            project_id=project_id,
            payload={
                "target": clean,
                "ports": [port] if port else [80, 443],
                "protocols": [protocol or "tcp"],
                "rationale": rationale,
                "evidence_ids": evidence_ids or [],
            },
        )
    except ValidationError as exc:
        if exc.code == "target_request_pending":
            return None
        raise


def propose_target_request(
    session: Session,
    *,
    actor_id: str,
    project_id: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    from broski.domain import assessments as assessments_service

    project = project_service.get_project(session, project_id)
    assessment = assessments_service.latest_assessment(session, project_id)
    if assessment is None:
        raise ValidationError(
            "An assessment is required before target requests", code="assessment_required"
        )
    target = str(payload.get("target") or "").strip()
    if not target:
        raise ValidationError("target is required", code="invalid_target_request")
    target_type = _target_type(target)
    ports = payload.get("ports")
    protocols = payload.get("protocols")
    rationale = str(payload.get("rationale") or "").strip()[:2000]
    existing = session.scalar(
        select(ReconLead).where(
            ReconLead.project_id == project.id,
            ReconLead.kind == "target_request",
            ReconLead.value == target,
        )
    )
    if existing is not None and existing.status == "pending":
        raise ValidationError(
            "Target request is already pending approval", code="target_request_pending"
        )
    if existing is not None and existing.status == "approved":
        return _snapshot(existing)
    details = {
        "target_type": target_type,
        "ports": ports if isinstance(ports, list) else [],
        "protocols": protocols if isinstance(protocols, list) else ["tcp"],
        "rationale": rationale,
        "requested_by": actor_id,
        "evidence_ids": payload.get("evidence_ids")
        if isinstance(payload.get("evidence_ids"), list)
        else [],
    }
    if existing is not None:
        lead = existing
        lead.status = "pending"
        lead.source = "agent_discovery"
        lead.details = details
    else:
        lead = ReconLead(
            project_id=project.id,
            assessment_id=assessment.id,
            kind="target_request",
            value=target,
            source="agent_discovery",
            status="pending",
            details=details,
        )
        session.add(lead)
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="target_request.proposed",
        entity_type="target_request",
        entity_id=lead.id,
        project_id=project.id,
        details=details,
    )
    session.commit()
    return _snapshot(lead)


def decide_target_request(
    session: Session,
    *,
    actor_id: str,
    request_id: str,
    approve: bool,
    note: str = "",
) -> dict[str, Any]:
    lead = session.get(ReconLead, request_id)
    if lead is None or lead.kind != "target_request":
        raise NotFoundError("Target request not found", code="target_request_not_found")
    if lead.status != "pending":
        raise ValidationError("Target request is not pending", code="target_request_not_pending")
    if not approve:
        lead.status = "denied"
        lead.details = {**(lead.details or {}), "decided_by": actor_id, "decision_note": note}
        record_audit_event(
            session,
            actor_id=actor_id,
            action="target_request.denied",
            entity_type="target_request",
            entity_id=lead.id,
            project_id=lead.project_id,
            details={"target": lead.value, "note": note},
        )
        session.commit()
        return _snapshot(lead)
    details = dict(lead.details or {})
    project = project_service.get_project(session, lead.project_id)
    if project.authorization is None:
        raise ValidationError(
            "An authorization record is required before approving a target request",
            code="authorization_required",
        )
    rule = project_service.add_scope_rule(
        session,
        actor_id=actor_id,
        project_id=lead.project_id,
        action="allow",
        target_type=_target_type(lead.value),
        target_value=lead.value,
        ports=details.get("ports") or None,
        protocols=details.get("protocols") or None,
        confirm=True,
    )
    lead.status = "approved"
    lead.details = {
        **details,
        "decided_by": actor_id,
        "decision_note": note,
        "scope_rule_id": rule.id,
    }
    from broski.domain import assessments as assessments_service

    project = project_service.get_project(session, lead.project_id)
    authorization = project.authorization
    if authorization is not None:
        scope_snapshot = {
            "action": "allow",
            "target_type": _target_type(lead.value),
            "target_value": lead.value,
            "ports": details.get("ports") or None,
            "protocols": details.get("protocols") or None,
            "methods": None,
        }
        if not project_service._authorization_covers_scope(
            list(authorization.authorized_targets or []), scope_snapshot
        ):
            before_auth = list(authorization.authorized_targets or [])
            updated_targets = list(dict.fromkeys([*before_auth, lead.value]))
            authorization.authorized_targets = updated_targets
            authorization.updated_at = utcnow()
            session.flush()
            record_audit_event(
                session,
                actor_id=actor_id,
                action="authorization.expanded_by_target_request",
                entity_type="authorization",
                entity_id=authorization.id,
                project_id=lead.project_id,
                before={"authorized_targets": before_auth},
                after={"authorized_targets": updated_targets},
                details={"target_request_id": lead.id, "target": lead.value},
            )
    assessments_service.refresh_assessment_policy_snapshot(session, project)
    record_audit_event(
        session,
        actor_id=actor_id,
        action="target_request.approved",
        entity_type="target_request",
        entity_id=lead.id,
        project_id=lead.project_id,
        details={"target": lead.value, "scope_rule_id": rule.id, "note": note},
    )
    session.commit()
    return _snapshot(lead)
