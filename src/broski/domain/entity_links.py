"""Minimal graph-ready provenance links between domain entities."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.db.models import EntityLinkRecord


def entity_link_snapshot(link: EntityLinkRecord) -> dict[str, Any]:
    return {
        "id": link.id,
        "project_id": link.project_id,
        "from_type": link.from_type,
        "from_id": link.from_id,
        "relation": link.relation,
        "to_type": link.to_type,
        "to_id": link.to_id,
        "source_session_id": link.source_session_id,
        "evidence_ids": list(link.evidence_ids or []),
        "confidence": link.confidence,
        "details": dict(link.details or {}),
        "created_at": link.created_at.isoformat() if link.created_at else None,
    }


def create_entity_link(
    db: Session,
    *,
    project_id: str,
    from_type: str,
    from_id: str,
    relation: str,
    to_type: str,
    to_id: str,
    source_session_id: str | None = None,
    evidence_ids: list[str] | None = None,
    confidence: float | None = None,
    details: dict[str, Any] | None = None,
    commit: bool = True,
) -> EntityLinkRecord:
    link = EntityLinkRecord(
        project_id=project_id,
        from_type=from_type,
        from_id=from_id,
        relation=relation,
        to_type=to_type,
        to_id=to_id,
        source_session_id=source_session_id,
        evidence_ids=list(evidence_ids or []),
        confidence=confidence,
        details=dict(details or {}),
    )
    db.add(link)
    db.flush()
    if commit:
        db.commit()
    return link


def list_entity_links(
    db: Session, *, project_id: str, limit: int = 200
) -> list[EntityLinkRecord]:
    return list(
        db.scalars(
            select(EntityLinkRecord)
            .where(EntityLinkRecord.project_id == project_id)
            .order_by(EntityLinkRecord.created_at.desc(), EntityLinkRecord.id.desc())
            .limit(limit)
        )
    )
