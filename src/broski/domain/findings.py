"""Finding, risk-assessment, agent-run queries and human verification services."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from broski.core.errors import (
    ConfirmationRequiredError,
    NotFoundError,
    ValidationError,
)
from broski.db.models import (
    AgentRun,
    Evidence,
    Finding,
    Report,
    ResearchItem,
    RiskAssessment,
    ValidationRecord,
    utcnow,
)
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


def upsert_finding_from_validation(
    session: Session,
    *,
    actor_id: str,
    project_id: str,
    research_item: ResearchItem,
    rationale: str,
    evidence_ids: list[str],
    confidence: str,
    validation_method: str,
) -> Finding:
    severity = (
        research_item.severity
        if research_item.severity
        in (
            "info",
            "low",
            "medium",
            "high",
            "critical",
        )
        else "medium"
    )
    if research_item.cvss_score is not None:
        from broski.domain.research_verification import severity_from_cvss

        severity = severity_from_cvss(float(research_item.cvss_score))
    cwe_refs = list(research_item.cwe_refs or [])
    cwe = str(cwe_refs[0]) if cwe_refs else None
    cve_refs = sorted({str(ref) for ref in research_item.cve_refs or []})
    evidence = sorted({str(item) for item in evidence_ids})
    fingerprint = hashlib.sha256(
        json.dumps(
            {"project_id": project_id, "research_item_id": research_item.id},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    details = {
        "research_item_id": research_item.id,
        "research_type": research_item.research_type,
        "knowledge_key": (research_item.details or {}).get("knowledge_key"),
        "validation_method": validation_method,
        "validation_rationale": rationale[:2000],
        "validation_confidence": confidence,
    }
    existing = session.scalars(
        select(Finding).where(
            Finding.project_id == project_id,
            Finding.dedupe_fingerprint == fingerprint,
        )
    ).first()
    if existing is not None:
        merged_evidence = list(existing.evidence_ids or [])
        for evidence_id in evidence:
            if evidence_id not in merged_evidence:
                merged_evidence.append(evidence_id)
        existing.evidence_ids = merged_evidence
        existing.asset_id = existing.asset_id or research_item.asset_id
        existing.asset_identifier = research_item.asset_identifier or existing.asset_identifier
        if research_item.port is not None:
            existing.port = research_item.port
        if research_item.protocol:
            existing.protocol = research_item.protocol
        if research_item.service:
            existing.service = research_item.service
        if research_item.cvss_score is not None:
            from broski.domain.research_verification import severity_from_cvss

            existing.severity = severity_from_cvss(float(research_item.cvss_score))
        existing.cve_refs = sorted(set(existing.cve_refs or []) | set(cve_refs))
        if not existing.cwe and cwe:
            existing.cwe = cwe
        if research_item.cvss_score is not None and (
            existing.cvss_score is None or research_item.cvss_score > existing.cvss_score
        ):
            existing.cvss_score = research_item.cvss_score
        existing.details = {**(existing.details or {}), **details}
        if existing.validation_status not in ("verified", "supported"):
            existing.validation_status = "supported"
        existing.dedupe_count = int(existing.dedupe_count or 1) + 1
        existing.updated_at = utcnow()
        session.flush()
        record_audit_event(
            session,
            actor_id=actor_id,
            action="finding.deduplicated",
            entity_type="finding",
            entity_id=existing.id,
            project_id=project_id,
            details={
                "source": "validation",
                "research_item_id": research_item.id,
                "fingerprint": fingerprint,
            },
        )
        return existing
    finding = Finding(
        project_id=project_id,
        title=research_item.title[:500],
        description=(research_item.summary or rationale)[:10000],
        severity=severity,
        cwe=cwe,
        cve_refs=cve_refs,
        cvss_score=research_item.cvss_score,
        cvss_vector=None,
        asset_id=research_item.asset_id,
        asset_identifier=research_item.asset_identifier,
        port=research_item.port,
        protocol=research_item.protocol,
        service=research_item.service,
        source="validation",
        source_name=validation_method[:255],
        evidence_ids=evidence,
        validation_status="supported",
        dedupe_fingerprint=fingerprint,
        dedupe_count=1,
        details=details,
    )
    session.add(finding)
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="finding.created_from_validation",
        entity_type="finding",
        entity_id=finding.id,
        project_id=project_id,
        details={
            "title": finding.title,
            "severity": finding.severity,
            "research_item_id": research_item.id,
            "fingerprint": fingerprint,
        },
    )
    return finding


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


def finding_snapshot(finding: Finding) -> dict[str, Any]:
    return {
        "id": finding.id,
        "project_id": finding.project_id,
        "title": finding.title,
        "description": finding.description,
        "severity": finding.severity,
        "cwe": finding.cwe,
        "cve_refs": list(finding.cve_refs or []),
        "cvss_score": finding.cvss_score,
        "cvss_vector": finding.cvss_vector,
        "asset_id": finding.asset_id,
        "asset_identifier": finding.asset_identifier,
        "port": finding.port,
        "protocol": finding.protocol,
        "service": finding.service,
        "source": finding.source,
        "source_name": finding.source_name,
        "evidence_ids": list(finding.evidence_ids or []),
        "validation_status": finding.validation_status,
        "dedupe_fingerprint": finding.dedupe_fingerprint,
        "dedupe_count": finding.dedupe_count,
        "details": finding.details or {},
    }


def _cleanup_finding_references(session: Session, *, project_id: str, finding_id: str) -> None:
    reports = session.scalars(select(Report).where(Report.project_id == project_id)).all()
    for report in reports:
        flagged = list(report.flagged_finding_ids or [])
        if finding_id not in flagged:
            continue
        report.flagged_finding_ids = [item for item in flagged if item != finding_id]
        updated = report.markdown_content.replace(f"finding_id={finding_id}", "")
        report.markdown_content = updated

    research_items = session.scalars(
        select(ResearchItem).where(ResearchItem.project_id == project_id)
    ).all()
    for item in research_items:
        finding_ids = list(item.finding_ids or [])
        if finding_id in finding_ids:
            item.finding_ids = [item_id for item_id in finding_ids if item_id != finding_id]

    validation_records = session.scalars(
        select(ValidationRecord).where(ValidationRecord.project_id == project_id)
    ).all()
    for record in validation_records:
        finding_ids = list(record.finding_ids or [])
        if finding_id in finding_ids:
            record.finding_ids = [item_id for item_id in finding_ids if item_id != finding_id]


def delete_finding(
    session: Session,
    *,
    actor_id: str,
    finding_id: str,
    confirm: bool = False,
) -> None:
    if not confirm:
        raise ConfirmationRequiredError("finding deletion")
    finding = _load_finding(session, finding_id)
    before = finding_snapshot(finding)
    project_id = finding.project_id
    _cleanup_finding_references(session, project_id=project_id, finding_id=finding_id)
    session.delete(finding)
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="finding.deleted",
        entity_type="finding",
        entity_id=finding_id,
        project_id=project_id,
        before=before,
    )
    session.commit()


def delete_findings(
    session: Session,
    *,
    actor_id: str,
    finding_ids: list[str],
    confirm: bool = False,
) -> list[str]:
    if not confirm:
        raise ConfirmationRequiredError("finding deletion")
    unique_ids = list(dict.fromkeys(item for item in finding_ids if item.strip()))
    if not unique_ids:
        raise ValidationError(
            "Select at least one finding to delete",
            code="no_findings_selected",
        )
    findings = [_load_finding(session, finding_id) for finding_id in unique_ids]
    snapshots = [finding_snapshot(finding) for finding in findings]
    for finding in findings:
        _cleanup_finding_references(session, project_id=finding.project_id, finding_id=finding.id)
    for finding in findings:
        session.delete(finding)
    session.flush()
    for snapshot in snapshots:
        record_audit_event(
            session,
            actor_id=actor_id,
            action="finding.deleted",
            entity_type="finding",
            entity_id=snapshot["id"],
            project_id=snapshot["project_id"],
            before=snapshot,
        )
    session.commit()
    return unique_ids
