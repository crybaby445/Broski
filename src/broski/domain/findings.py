"""Finding, risk-assessment, agent-run queries and human verification services."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from broski.core.errors import NotFoundError, ValidationError
from broski.db.models import AgentRun, Evidence, Finding, RiskAssessment, utcnow
from broski.domain.audit import record_audit_event

FINDING_VALIDATION_STATUSES = (
    "unverified",
    "supported",
    "needs_review",
    "verified",
    "rejected",
)
EVIDENCE_VALIDATION_STATUSES = (
    "unvalidated",
    "supported",
    "contradictory",
    "verified",
    "rejected",
)


def _load_finding(session: Session, finding_id: str) -> Finding:
    stmt = (
        select(Finding)
        .options(selectinload(Finding.risk_assessment), selectinload(Finding.asset))
        .where(Finding.id == finding_id)
        .execution_options(populate_existing=True)
    )
    finding = session.scalars(stmt).first()
    if finding is None:
        raise NotFoundError(f"Finding '{finding_id}' not found")
    return finding


def get_finding(session: Session, finding_id: str) -> Finding:
    return _load_finding(session, finding_id)


def list_findings(session: Session, *, project_id: str) -> list[Finding]:
    stmt = (
        select(Finding)
        .options(selectinload(Finding.risk_assessment), selectinload(Finding.asset))
        .where(Finding.project_id == project_id)
        .order_by(Finding.created_at.desc())
    )
    return list(session.scalars(stmt))


def list_risk_assessments(session: Session, *, project_id: str) -> list[RiskAssessment]:
    stmt = (
        select(RiskAssessment)
        .where(RiskAssessment.project_id == project_id)
        .order_by(RiskAssessment.computed_score.desc(), RiskAssessment.created_at.desc())
    )
    return list(session.scalars(stmt))


def list_agent_runs(session: Session, *, project_id: str) -> list[AgentRun]:
    stmt = (
        select(AgentRun)
        .where(AgentRun.project_id == project_id)
        .order_by(AgentRun.created_at.desc(), AgentRun.id.desc())
    )
    return list(session.scalars(stmt))


def update_finding_validation(
    session: Session,
    *,
    actor_id: str,
    finding_id: str,
    validation_status: str,
    note: str | None = None,
) -> Finding:
    if validation_status not in FINDING_VALIDATION_STATUSES:
        raise ValidationError(
            f"validation_status must be one of {list(FINDING_VALIDATION_STATUSES)}",
            code="invalid_validation_status",
        )
    finding = _load_finding(session, finding_id)
    review: dict[str, Any] = {
        "status": validation_status,
        "note": note,
        "actor_id": actor_id,
        "reviewed_at": utcnow().isoformat(),
    }
    before = {
        "validation_status": finding.validation_status,
        "validation_review": (finding.details or {}).get("validation_review"),
    }
    finding.validation_status = validation_status
    details = dict(finding.details or {})
    details["validation_review"] = review
    finding.details = details
    finding.updated_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="finding.validation_updated",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        before=before,
        after={"validation_status": validation_status, "validation_review": review},
        details={"note": note},
    )
    session.commit()
    return _load_finding(session, finding.id)


def update_evidence_validation(
    session: Session,
    *,
    actor_id: str,
    evidence_id: str,
    validation_status: str,
    note: str | None = None,
) -> Evidence:
    if validation_status not in EVIDENCE_VALIDATION_STATUSES:
        raise ValidationError(
            f"validation_status must be one of {list(EVIDENCE_VALIDATION_STATUSES)}",
            code="invalid_validation_status",
        )
    evidence = session.get(Evidence, evidence_id)
    if evidence is None:
        raise NotFoundError(f"Evidence '{evidence_id}' not found")
    before = {
        "validation_status": evidence.validation_status,
        "validation_review": (evidence.details or {}).get("validation_review"),
    }
    review: dict[str, Any] = {
        "status": validation_status,
        "note": note,
        "actor_id": actor_id,
        "reviewed_at": utcnow().isoformat(),
    }
    evidence.validation_status = validation_status
    details = dict(evidence.details or {})
    details["validation_review"] = review
    evidence.details = details
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="evidence.validation_updated",
        entity_type="evidence",
        entity_id=evidence.id,
        project_id=evidence.project_id,
        before=before,
        after={"validation_status": validation_status, "validation_review": review},
        details={"note": note},
    )
    session.commit()
    session.refresh(evidence)
    return evidence
