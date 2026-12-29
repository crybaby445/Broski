"""Versioned shared blackboard for agent campaigns."""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.core.errors import BroskiError, NotFoundError, ValidationError
from broski.db.models import AgentBlackboardEntry, AgentCampaign, AgentSession, utcnow
from broski.domain.audit import record_audit_event

MAX_BLACKBOARD_VALUE_BYTES = 262_144


def blackboard_snapshot(entry: AgentBlackboardEntry) -> dict[str, Any]:
    return {
        "id": entry.id,
        "campaign_id": entry.campaign_id,
        "project_id": entry.project_id,
        "namespace": entry.namespace,
        "key": entry.key,
        "value": entry.value,
        "version": entry.version,
        "updated_by_session_id": entry.updated_by_session_id,
        "created_at": entry.created_at.isoformat() if entry.created_at else None,
        "updated_at": entry.updated_at.isoformat() if entry.updated_at else None,
    }


def get_blackboard_entry(
    db: Session, *, campaign_id: str, namespace: str, key: str
) -> AgentBlackboardEntry | None:
    return db.scalars(
        select(AgentBlackboardEntry).where(
            AgentBlackboardEntry.campaign_id == campaign_id,
            AgentBlackboardEntry.namespace == namespace,
            AgentBlackboardEntry.key == key,
        )
    ).first()


def list_blackboard_entries(
    db: Session, *, campaign_id: str, namespace: str | None = None
) -> list[AgentBlackboardEntry]:
    stmt = (
        select(AgentBlackboardEntry)
        .where(AgentBlackboardEntry.campaign_id == campaign_id)
        .order_by(AgentBlackboardEntry.namespace, AgentBlackboardEntry.key)
    )
    if namespace is not None:
        stmt = stmt.where(AgentBlackboardEntry.namespace == namespace)
    return list(db.scalars(stmt))


def publish_blackboard(
    db: Session,
    *,
    campaign_id: str,
    namespace: str,
    key: str,
    value: Any,
    actor_id: str,
    expected_version: int | None = None,
    session_id: str | None = None,
    commit: bool = True,
) -> AgentBlackboardEntry:
    clean_namespace = namespace.strip() if isinstance(namespace, str) else ""
    clean_key = key.strip() if isinstance(key, str) else ""
    if not clean_namespace or len(clean_namespace) > 128:
        raise ValidationError(
            "Blackboard namespace must be between 1 and 128 characters",
            code="invalid_blackboard_entry",
        )
    if not clean_key or len(clean_key) > 128:
        raise ValidationError(
            "Blackboard key must be between 1 and 128 characters",
            code="invalid_blackboard_entry",
        )
    if expected_version is not None and (
        isinstance(expected_version, bool)
        or not isinstance(expected_version, int)
        or expected_version < 0
    ):
        raise ValidationError(
            "expected_version must be a non-negative integer",
            code="invalid_blackboard_entry",
        )
    serialized_value = json.dumps(
        value, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8")
    if len(serialized_value) > MAX_BLACKBOARD_VALUE_BYTES:
        raise ValidationError(
            f"Blackboard value exceeds {MAX_BLACKBOARD_VALUE_BYTES} bytes",
            code="blackboard_value_too_large",
        )
    campaign = db.get(AgentCampaign, campaign_id)
    if campaign is None:
        raise NotFoundError(
            f"Agent campaign '{campaign_id}' not found",
            code="agent_campaign_not_found",
        )
    if session_id is not None:
        agent_session = db.get(AgentSession, session_id)
        if agent_session is None:
            raise NotFoundError(
                f"Agent session '{session_id}' not found",
                code="agent_session_not_found",
            )
        if agent_session.campaign_id != campaign.id:
            raise ValidationError(
                "Blackboard session must belong to the same campaign",
                code="invalid_blackboard_entry",
            )
    stmt = select(AgentBlackboardEntry).where(
        AgentBlackboardEntry.campaign_id == campaign.id,
        AgentBlackboardEntry.namespace == clean_namespace,
        AgentBlackboardEntry.key == clean_key,
    )
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    entry = db.scalars(stmt).first()
    now = utcnow()
    if entry is None:
        if expected_version is not None and expected_version != 0:
            raise BroskiError(
                "Blackboard entry does not exist at expected version",
                code="blackboard_version_conflict",
                status_code=409,
                details={
                    "expected_version": expected_version,
                    "current_version": 0,
                    "namespace": clean_namespace,
                    "key": clean_key,
                },
            )
        entry = AgentBlackboardEntry(
            campaign_id=campaign.id,
            project_id=campaign.project_id,
            namespace=clean_namespace,
            key=clean_key,
            value=value,
            version=1,
            updated_by_session_id=session_id,
        )
        db.add(entry)
        db.flush()
        record_audit_event(
            db,
            actor_id=actor_id,
            action="agent.blackboard_created",
            entity_type="agent_blackboard",
            entity_id=entry.id,
            project_id=campaign.project_id,
            details=blackboard_snapshot(entry),
        )
    else:
        if expected_version is not None and expected_version != entry.version:
            raise BroskiError(
                "Blackboard version conflict",
                code="blackboard_version_conflict",
                status_code=409,
                details={
                    "expected_version": expected_version,
                    "current_version": entry.version,
                    "namespace": clean_namespace,
                    "key": clean_key,
                },
            )
        before = blackboard_snapshot(entry)
        entry.value = value
        entry.version += 1
        entry.updated_by_session_id = session_id
        entry.updated_at = now
        db.flush()
        record_audit_event(
            db,
            actor_id=actor_id,
            action="agent.blackboard_updated",
            entity_type="agent_blackboard",
            entity_id=entry.id,
            project_id=campaign.project_id,
            before=before,
            details=blackboard_snapshot(entry),
        )
    db.flush()
    if commit:
        db.commit()
    return entry
