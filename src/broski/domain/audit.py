"""Append-only audit event helper functions."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.db.assessment_context import current_assessment_id
from broski.db.models import AuditEvent


def record_audit_event(
    session: Session,
    *,
    actor_id: str,
    action: str,
    entity_type: str,
    entity_id: str,
    project_id: str | None = None,
    assessment_id: str | None = None,
    before: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
    details: dict[str, Any] | None = None,
) -> AuditEvent:
    event = AuditEvent(
        actor_id=actor_id,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        project_id=project_id,
        assessment_id=assessment_id or current_assessment_id(),
        before_state=before,
        after_state=after,
        details=details,
    )
    session.add(event)
    session.flush()
    return event


def list_audit_events(
    session: Session,
    *,
    project_id: str | None = None,
    assessment_id: str | None = None,
    limit: int = 200,
) -> list[AuditEvent]:
    stmt = select(AuditEvent).order_by(AuditEvent.id.desc()).limit(limit)
    if project_id is not None:
        stmt = stmt.where(AuditEvent.project_id == project_id)
    if assessment_id is not None:
        stmt = stmt.where(AuditEvent.assessment_id == assessment_id)
    return list(session.scalars(stmt))
