"""Validation records: confirmation/refutation of research items from recon evidence."""

from __future__ import annotations

from collections import Counter
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.core.errors import NotFoundError, ValidationError
from broski.db.models import AssessmentProject, ResearchItem, ValidationRecord, utcnow
from broski.domain import research as research_service
from broski.domain.audit import record_audit_event

VALIDATION_VERDICTS = ("confirmed", "refuted", "inconclusive", "needs_review", "error")
_CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}
_VERDICT_TO_RESEARCH_STATUS = {
    "confirmed": "supported",
    "refuted": "rejected",
    "inconclusive": "needs_review",
    "needs_review": "needs_review",
    "error": "needs_review",
}


def validation_record_snapshot(record: ValidationRecord) -> dict[str, Any]:
    return {
        "id": record.id,
        "project_id": record.project_id,
        "research_item_id": record.research_item_id,
        "asset_identifier": record.asset_identifier,
        "port": record.port,
        "protocol": record.protocol,
        "service": record.service,
        "product": record.product,
        "version": record.version,
        "validation_method": record.validation_method,
        "verdict": record.verdict,
        "confidence": record.confidence,
        "rationale": record.rationale,
        "evidence_ids": list(record.evidence_ids or []),
        "finding_ids": list(record.finding_ids or []),
        "job_ids": list(record.job_ids or []),
        "source": record.source,
        "details": record.details or {},
        "checked_at": record.checked_at.isoformat() if record.checked_at else None,
        "created_at": record.created_at.isoformat() if record.created_at else None,
        "updated_at": record.updated_at.isoformat() if record.updated_at else None,
    }


def list_validation_records(
    session: Session, *, project_id: str | None = None
) -> list[ValidationRecord]:
    stmt = select(ValidationRecord).order_by(ValidationRecord.checked_at.desc())
    if project_id is not None:
        stmt = stmt.where(ValidationRecord.project_id == project_id)
    return list(session.scalars(stmt))


def get_validation_record(session: Session, record_id: str) -> ValidationRecord:
    record = session.get(ValidationRecord, record_id)
    if record is None:
        raise NotFoundError(f"Validation record '{record_id}' not found")
    return record


def get_validation_record_for_item(
    session: Session, *, project_id: str, research_item_id: str
) -> ValidationRecord | None:
    return session.scalars(
        select(ValidationRecord).where(
            ValidationRecord.project_id == project_id,
            ValidationRecord.research_item_id == research_item_id,
        )
    ).first()


def _merge_list(current: Any, incoming: Any) -> list[Any]:
    merged: list[Any] = []
    for item in [*(current or []), *(incoming or [])]:
        if item not in merged:
            merged.append(item)
    return merged


def _sync_research_item(
    session: Session,
    *,
    actor_id: str,
    item: ResearchItem,
    verdict: str,
    confidence: str,
    rationale: str,
    record: ValidationRecord,
) -> None:
    before_status = item.validation_status
    item.validation_status = _VERDICT_TO_RESEARCH_STATUS.get(verdict, "needs_review")
    details = dict(item.details or {})
    details["validation_result"] = {
        "record_id": record.id,
        "verdict": verdict,
        "confidence": confidence,
        "rationale": rationale,
        "validation_method": record.validation_method,
        "checked_at": record.checked_at.isoformat() if record.checked_at else None,
    }
    item.details = details
    item.last_seen = utcnow()
    session.flush()
    if before_status != item.validation_status:
        record_audit_event(
            session,
            actor_id=actor_id,
            action="research.validation_updated",
            entity_type="research_item",
            entity_id=item.id,
            project_id=item.project_id,
            before={"validation_status": before_status},
            after={"validation_status": item.validation_status},
            details={
                "validation_record_id": record.id,
                "verdict": verdict,
                "confidence": confidence,
            },
        )


def record_validation_result(
    session: Session,
    *,
    actor_id: str,
    project_id: str,
    research_item: ResearchItem,
    verdict: str,
    confidence: str,
    rationale: str,
    validation_method: str = "evidence_review",
    evidence_ids: list[str] | None = None,
    finding_ids: list[str] | None = None,
    job_ids: list[str] | None = None,
    source: str = "validation_evidence",
    details: dict[str, Any] | None = None,
) -> ValidationRecord:
    if verdict not in VALIDATION_VERDICTS:
        raise ValidationError(
            f"verdict must be one of {list(VALIDATION_VERDICTS)}",
            code="invalid_validation_verdict",
        )
    if confidence not in _CONFIDENCE_RANK:
        confidence = "medium"
    if research_item.project_id != project_id:
        raise ValidationError(
            "Research item does not belong to the project",
            code="invalid_research_item",
        )
    now = utcnow()
    record = get_validation_record_for_item(
        session,
        project_id=project_id,
        research_item_id=research_item.id,
    )
    detail_payload = dict(details or {})
    if record is None:
        record = ValidationRecord(
            project_id=project_id,
            research_item_id=research_item.id,
            asset_identifier=research_item.asset_identifier,
            port=research_item.port,
            protocol=research_item.protocol,
            service=research_item.service,
            product=research_item.product,
            version=research_item.version,
            validation_method=validation_method,
            verdict=verdict,
            confidence=confidence,
            rationale=rationale.strip() or "No rationale recorded.",
            evidence_ids=_merge_list([], evidence_ids or []),
            finding_ids=_merge_list([], finding_ids or []),
            job_ids=_merge_list([], job_ids or []),
            source=source,
            details=detail_payload,
            checked_at=now,
            created_at=now,
            updated_at=now,
        )
        session.add(record)
        session.flush()
        _sync_research_item(
            session,
            actor_id=actor_id,
            item=research_item,
            verdict=verdict,
            confidence=confidence,
            rationale=record.rationale,
            record=record,
        )
        record_audit_event(
            session,
            actor_id=actor_id,
            action="validation.record_created",
            entity_type="validation_record",
            entity_id=record.id,
            project_id=project_id,
            after=validation_record_snapshot(record),
            details={
                "research_item_id": research_item.id,
                "research_item_validation_status": research_item.validation_status,
            },
        )
        session.commit()
        return record

    before = validation_record_snapshot(record)
    history = list((record.details or {}).get("history") or [])
    history.append(
        {
            "verdict": record.verdict,
            "confidence": record.confidence,
            "checked_at": record.checked_at.isoformat() if record.checked_at else None,
            "source": record.source,
        }
    )
    record.asset_identifier = research_item.asset_identifier
    record.port = research_item.port
    record.protocol = research_item.protocol
    record.service = research_item.service
    record.product = research_item.product
    record.version = research_item.version
    record.validation_method = validation_method
    record.verdict = verdict
    record.confidence = confidence
    record.rationale = rationale.strip() or record.rationale
    record.evidence_ids = _merge_list(record.evidence_ids, evidence_ids or [])
    record.finding_ids = _merge_list(record.finding_ids, finding_ids or [])
    record.job_ids = _merge_list(record.job_ids, job_ids or [])
    record.source = source
    record.details = {
        **(record.details or {}),
        **detail_payload,
        "history": history[-20:],
    }
    record.checked_at = now
    record.updated_at = now
    session.flush()
    _sync_research_item(
        session,
        actor_id=actor_id,
        item=research_item,
        verdict=verdict,
        confidence=confidence,
        rationale=record.rationale,
        record=record,
    )
    record_audit_event(
        session,
        actor_id=actor_id,
        action="validation.record_updated",
        entity_type="validation_record",
        entity_id=record.id,
        project_id=project_id,
        before=before,
        after=validation_record_snapshot(record),
        details={
            "research_item_id": research_item.id,
            "research_item_validation_status": research_item.validation_status,
        },
    )
    session.commit()
    return record


def merge_validation_details(
    session: Session,
    *,
    actor_id: str,
    record: ValidationRecord,
    details: dict[str, Any],
    confidence: str | None = None,
    rationale: str | None = None,
) -> ValidationRecord:
    before = validation_record_snapshot(record)
    record.details = {**(record.details or {}), **details}
    if confidence in _CONFIDENCE_RANK:
        record.confidence = confidence
    if rationale:
        record.rationale = rationale
    record.checked_at = utcnow()
    record.updated_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="validation.record_updated",
        entity_type="validation_record",
        entity_id=record.id,
        project_id=record.project_id,
        before=before,
        after=validation_record_snapshot(record),
        details={"research_item_id": record.research_item_id},
    )
    session.commit()
    return record


def derive_validation_gaps(
    session: Session, project: AssessmentProject
) -> list[dict[str, Any]]:
    items = research_service.list_research_items(session, project_id=project.id)
    records = list_validation_records(session, project_id=project.id)
    if not items:
        return [
            {
                "code": "no_research_items",
                "severity": "medium",
                "message": "No research items exist to validate yet.",
            }
        ]
    gaps: list[dict[str, Any]] = []
    record_by_item = {record.research_item_id: record for record in records}
    unvalidated = [item for item in items if item.id not in record_by_item]
    if unvalidated:
        gaps.append(
            {
                "code": (
                    "validation_not_started"
                    if len(unvalidated) == len(items)
                    else "items_unvalidated"
                ),
                "severity": "medium",
                "count": len(unvalidated),
                "message": f"{len(unvalidated)} research item(s) have no validation record.",
            }
        )
    needs_confirmation = [
        record
        for record in records
        if record.verdict in ("inconclusive", "needs_review")
    ]
    if needs_confirmation:
        gaps.append(
            {
                "code": "needs_confirmation",
                "severity": "medium",
                "count": len(needs_confirmation),
                "message": f"{len(needs_confirmation)} research item(s) remain unconfirmed.",
            }
        )
    errors = [record for record in records if record.verdict == "error"]
    if errors:
        gaps.append(
            {
                "code": "validation_errors",
                "severity": "high",
                "count": len(errors),
                "message": f"{len(errors)} validation record(s) ended in error.",
            }
        )
    missing_evidence = [
        record
        for record in records
        if record.verdict in ("confirmed", "refuted")
        and not (record.evidence_ids or [])
        and not (record.finding_ids or [])
    ]
    if missing_evidence:
        gaps.append(
            {
                "code": "validation_evidence_missing",
                "severity": "low",
                "count": len(missing_evidence),
                "message": "Some confirmed/refuted records lack linked evidence or findings.",
            }
        )
    return gaps


def validation_snapshot(
    session: Session, project: AssessmentProject
) -> dict[str, Any]:
    items = research_service.list_research_items(session, project_id=project.id)
    records = list_validation_records(session, project_id=project.id)
    record_by_item = {record.research_item_id: record for record in records}
    item_by_id = {item.id: item for item in items}
    by_verdict = Counter(record.verdict for record in records)
    by_confidence = Counter(record.confidence for record in records)
    by_method = Counter(record.validation_method for record in records)
    return {
        "project_id": project.id,
        "record_count": len(records),
        "research_item_count": len(items),
        "validated_count": sum(
            1 for item in items if item.id in record_by_item
        ),
        "unvalidated_count": sum(
            1 for item in items if item.id not in record_by_item
        ),
        "by_verdict": dict(sorted(by_verdict.items())),
        "by_confidence": dict(sorted(by_confidence.items())),
        "by_method": dict(sorted(by_method.items())),
        "unvalidated_items": [
            {
                "id": item.id,
                "title": item.title,
                "research_type": item.research_type,
            }
            for item in items
            if item.id not in record_by_item
        ],
        "records": [
            {
                **validation_record_snapshot(record),
                "research_title": (
                    item_by_id[record.research_item_id].title
                    if record.research_item_id in item_by_id
                    else None
                ),
                "research_type": (
                    item_by_id[record.research_item_id].research_type
                    if record.research_item_id in item_by_id
                    else None
                ),
            }
            for record in records
        ],
        "gaps": derive_validation_gaps(session, project),
    }


def validation_planning_context(
    session: Session, project: AssessmentProject
) -> dict[str, Any]:
    snapshot = validation_snapshot(session, project)
    return {
        "validation_record_count": snapshot["record_count"],
        "validated_count": snapshot["validated_count"],
        "unvalidated_count": snapshot["unvalidated_count"],
        "by_verdict": snapshot["by_verdict"],
        "records": [
            {
                "research_item_id": record["research_item_id"],
                "title": record.get("research_title"),
                "verdict": record["verdict"],
                "confidence": record["confidence"],
                "validation_method": record["validation_method"],
            }
            for record in snapshot["records"][:100]
        ],
        "gaps": snapshot["gaps"],
    }
