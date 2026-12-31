"""Structured security research records derived from recon results."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.core.errors import NotFoundError, ValidationError
from broski.db.models import AssessmentProject, ResearchItem, utcnow
from broski.domain import evidence as evidence_service
from broski.domain import findings as findings_service
from broski.domain import recon as recon_service
from broski.domain.audit import record_audit_event

RESEARCH_TYPES = ("vulnerability", "exploitation", "exposure", "correlation", "validation")
RESEARCH_VALIDATION_STATUSES = ("candidate", "needs_review", "supported", "rejected")
_CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3}
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def research_item_snapshot(item: ResearchItem) -> dict[str, Any]:
    return {
        "id": item.id,
        "project_id": item.project_id,
        "asset_id": item.asset_id,
        "asset_identifier": item.asset_identifier,
        "port": item.port,
        "protocol": item.protocol,
        "service": item.service,
        "product": item.product,
        "version": item.version,
        "research_type": item.research_type,
        "title": item.title,
        "summary": item.summary,
        "cve_refs": list(item.cve_refs or []),
        "cwe_refs": list(item.cwe_refs or []),
        "severity": item.severity,
        "cvss_score": item.cvss_score,
        "confidence": item.confidence,
        "known_exploitation": item.known_exploitation,
        "validation_status": item.validation_status,
        "source": item.source,
        "references": list(item.references or []),
        "evidence_ids": list(item.evidence_ids or []),
        "finding_ids": list(item.finding_ids or []),
        "details": item.details or {},
        "first_seen": item.first_seen.isoformat() if item.first_seen else None,
        "last_seen": item.last_seen.isoformat() if item.last_seen else None,
    }


def list_research_items(session: Session, *, project_id: str) -> list[ResearchItem]:
    return list(
        session.scalars(
            select(ResearchItem)
            .where(ResearchItem.project_id == project_id)
            .order_by(ResearchItem.severity.desc(), ResearchItem.title)
        )
    )


def get_research_item(session: Session, research_item_id: str) -> ResearchItem:
    item = session.get(ResearchItem, research_item_id)
    if item is None:
        raise NotFoundError(f"Research item '{research_item_id}' not found")
    return item


def _fingerprint(
    *,
    research_type: str,
    title: str,
    cve_refs: list[str],
    cwe_refs: list[str],
    asset_identifier: str | None,
    port: int | None,
    product: str | None,
    version: str | None,
    knowledge_key: str | None,
) -> str:
    parts = [
        research_type.lower(),
        title.lower(),
        "|".join(sorted(item.upper() for item in cve_refs)),
        "|".join(sorted(item.upper() for item in cwe_refs)),
        (asset_identifier or "").lower(),
        str(port or ""),
        (product or "").lower(),
        (version or "").lower(),
        (knowledge_key or "").lower(),
    ]
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def _merge_list(current: Any, incoming: Any) -> list[Any]:
    merged: list[Any] = []
    for item in [*(current or []), *(incoming or [])]:
        if item not in merged:
            merged.append(item)
    return merged


def _merge_references(current: Any, incoming: Any) -> list[dict[str, str]]:
    merged: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for reference in [*(current or []), *(incoming or [])]:
        if not isinstance(reference, dict):
            continue
        key = (str(reference.get("title") or ""), str(reference.get("url") or ""))
        if key in seen:
            continue
        seen.add(key)
        raw_url = str(reference.get("url") or "").strip()
        safe_url = raw_url if raw_url.startswith(("http://", "https://")) else ""
        merged.append(
            {
                "title": str(reference.get("title") or safe_url or raw_url),
                "url": safe_url,
            }
        )
    return merged


def upsert_research_item(
    session: Session,
    *,
    actor_id: str,
    project_id: str,
    research_type: str,
    title: str,
    summary: str,
    cve_refs: list[str] | None = None,
    cwe_refs: list[str] | None = None,
    severity: str | None = None,
    cvss_score: float | None = None,
    confidence: str = "medium",
    known_exploitation: str | None = None,
    validation_status: str = "needs_review",
    source: str | None = None,
    references: list[dict[str, str]] | None = None,
    asset_id: str | None = None,
    asset_identifier: str | None = None,
    port: int | None = None,
    protocol: str | None = None,
    service: str | None = None,
    product: str | None = None,
    version: str | None = None,
    evidence_ids: list[str] | None = None,
    finding_ids: list[str] | None = None,
    details: dict[str, Any] | None = None,
) -> ResearchItem:
    clean_title = title.strip()[:500]
    clean_cves = sorted({item.strip().upper() for item in (cve_refs or []) if item.strip()})
    clean_cwes = sorted({item.strip().upper() for item in (cwe_refs or []) if item.strip()})
    detail_payload = dict(details or {})
    knowledge_key = detail_payload.get("knowledge_key")
    fingerprint = _fingerprint(
        research_type=research_type,
        title=clean_title,
        cve_refs=clean_cves,
        cwe_refs=clean_cwes,
        asset_identifier=asset_identifier,
        port=port,
        product=product,
        version=version,
        knowledge_key=str(knowledge_key) if isinstance(knowledge_key, str) else None,
    )
    existing = session.scalars(
        select(ResearchItem).where(
            ResearchItem.project_id == project_id,
            ResearchItem.dedupe_fingerprint == fingerprint,
        )
    ).first()
    now = utcnow()
    if existing is not None:
        before = research_item_snapshot(existing)
        existing.last_seen = now
        existing.summary = summary.strip() or existing.summary
        existing.cve_refs = _merge_list(existing.cve_refs, clean_cves)
        existing.cwe_refs = _merge_list(existing.cwe_refs, clean_cwes)
        existing.references = _merge_references(existing.references, references or [])
        existing.evidence_ids = _merge_list(existing.evidence_ids, evidence_ids or [])
        existing.finding_ids = _merge_list(existing.finding_ids, finding_ids or [])
        existing.details = {**(existing.details or {}), **detail_payload}
        if asset_id and not existing.asset_id:
            existing.asset_id = asset_id
        if asset_identifier and not existing.asset_identifier:
            existing.asset_identifier = asset_identifier
        if port is not None and existing.port is None:
            existing.port = port
        if protocol and not existing.protocol:
            existing.protocol = protocol
        if service and not existing.service:
            existing.service = service
        if product and not existing.product:
            existing.product = product
        if version and not existing.version:
            existing.version = version
        if severity and _SEVERITY_RANK.get(severity, 0) > _SEVERITY_RANK.get(
            existing.severity or "", 0
        ):
            existing.severity = severity
        if cvss_score is not None and (
            existing.cvss_score is None or cvss_score > existing.cvss_score
        ):
            existing.cvss_score = cvss_score
        if _CONFIDENCE_RANK.get(confidence, 0) > _CONFIDENCE_RANK.get(existing.confidence, 0):
            existing.confidence = confidence
        if known_exploitation and not existing.known_exploitation:
            existing.known_exploitation = known_exploitation
        if source:
            sources = detail_payload.get("sources")
            existing_sources = list((existing.details or {}).get("sources") or [])
            if sources:
                existing_sources = _merge_list(existing_sources, sources)
            elif source not in existing_sources:
                existing_sources.append(source)
            existing.details = {**(existing.details or {}), "sources": existing_sources}
        if validation_status == "supported" and existing.validation_status == "candidate":
            existing.validation_status = validation_status
        session.flush()
        record_audit_event(
            session,
            actor_id=actor_id,
            action="research.item_updated",
            entity_type="research_item",
            entity_id=existing.id,
            project_id=project_id,
            before=before,
            after=research_item_snapshot(existing),
            details={"fingerprint": fingerprint},
        )
        return existing

    item = ResearchItem(
        project_id=project_id,
        asset_id=asset_id,
        asset_identifier=asset_identifier,
        port=port,
        protocol=protocol,
        service=service,
        product=product,
        version=version,
        research_type=research_type,
        title=clean_title,
        summary=summary.strip(),
        cve_refs=clean_cves,
        cwe_refs=clean_cwes,
        severity=severity,
        cvss_score=cvss_score,
        confidence=confidence if confidence in _CONFIDENCE_RANK else "medium",
        known_exploitation=known_exploitation,
        validation_status=(
            validation_status
            if validation_status in RESEARCH_VALIDATION_STATUSES
            else "needs_review"
        ),
        source=source,
        references=_merge_references([], references or []),
        evidence_ids=_merge_list([], evidence_ids or []),
        finding_ids=_merge_list([], finding_ids or []),
        dedupe_fingerprint=fingerprint,
        details={
            **detail_payload,
            **({"sources": [source]} if source else {}),
        },
        first_seen=now,
        last_seen=now,
    )
    session.add(item)
    session.flush()
    if asset_identifier:
        from broski.domain import target_requests as target_requests_service

        try:
            target_requests_service.propose_if_out_of_scope(
                session,
                actor_id=actor_id,
                project_id=project_id,
                target=asset_identifier,
                port=port,
                protocol=protocol,
                rationale=f"Research candidate for target {asset_identifier}: {clean_title}",
                evidence_ids=evidence_ids,
            )
        except Exception:
            session.rollback()
            session.add(item)
            session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="research.item_created",
        entity_type="research_item",
        entity_id=item.id,
        project_id=project_id,
        after=research_item_snapshot(item),
        details={"fingerprint": fingerprint},
    )
    return item


def _json_snippet(value: Any, limit: int = 8000) -> str:
    try:
        return json.dumps(value, sort_keys=True, default=str)[:limit]
    except (TypeError, ValueError):
        return str(value)[:limit]


def _collect_fingerprint_texts(
    snapshot: dict[str, Any],
    endpoints: list[Any],
    findings: list[Any],
    evidences: list[Any],
) -> list[str]:
    texts: list[str] = []

    def add(value: Any) -> None:
        if isinstance(value, str):
            cleaned = value.strip()
            if cleaned and cleaned not in texts:
                texts.append(cleaned[:8000])

    for asset in snapshot.get("assets", []):
        if isinstance(asset, dict):
            add(asset.get("identifier"))
            add(json.dumps(asset.get("details") or {}, sort_keys=True, default=str)[:4000])
    for service in snapshot.get("services", []):
        if isinstance(service, dict):
            for key in ("service", "name", "product", "version"):
                add(service.get(key))
    for endpoint in endpoints:
        add(endpoint.url)
        add(endpoint.path)
        add(endpoint.title)
        add(endpoint.content_type)
        add(" ".join(endpoint.technology or []))
        add(_json_snippet(endpoint.details, 4000))
    for finding in findings:
        add(finding.title)
        add(finding.description[:4000])
        add(finding.source_name)
        add(" ".join(finding.cve_refs or []))
        add(finding.cwe)
        add(_json_snippet(finding.details, 6000))
    for evidence in evidences:
        add(evidence.kind)
        add(evidence.filename)
        add(_json_snippet(evidence.details, 8000))
    return texts[:500]


def research_fingerprint_texts(
    session: Session,
    *,
    project_id: str,
    findings: list[Any] | None = None,
    evidences: list[Any] | None = None,
    snapshot: dict[str, Any] | None = None,
) -> list[str]:
    project = session.get(AssessmentProject, project_id)
    if project is None:
        raise NotFoundError(f"Project '{project_id}' not found")
    resolved_snapshot = snapshot or recon_service.recon_snapshot(session, project)
    resolved_findings = (
        findings
        if findings is not None
        else findings_service.list_findings(session, project_id=project_id)
    )
    resolved_evidences = (
        evidences
        if evidences is not None
        else evidence_service.list_evidence(session, project_id=project_id)
    )
    endpoints = recon_service.list_endpoints(session, project_id=project_id)
    return _collect_fingerprint_texts(
        resolved_snapshot, endpoints, resolved_findings, resolved_evidences
    )


def research_dossier(session: Session, project: AssessmentProject) -> dict[str, Any]:
    snapshot = recon_service.recon_snapshot(session, project)
    endpoints = recon_service.list_endpoints(session, project_id=project.id)
    coverage = recon_service.list_coverage(session, project_id=project.id)
    leads = recon_service.list_leads(session, project_id=project.id)
    findings = findings_service.list_findings(session, project_id=project.id)
    evidences = evidence_service.list_evidence(session, project_id=project.id)
    items = list_research_items(session, project_id=project.id)
    return {
        "project_id": project.id,
        "name": project.name,
        "authorization_present": snapshot["authorization_present"],
        "scan_roots": snapshot["scan_roots"],
        "asset_count": snapshot["asset_count"],
        "service_count": snapshot["service_count"],
        "endpoint_count": snapshot["endpoint_count"],
        "finding_count": len(findings),
        "evidence_count": len(evidences),
        "lead_count": snapshot["lead_count"],
        "coverage_count": snapshot["coverage_count"],
        "assets": snapshot["assets"][:100],
        "services": snapshot["services"][:200],
        "endpoints": [
            {
                "id": endpoint.id,
                "url": endpoint.url,
                "path": endpoint.path,
                "status_code": endpoint.status_code,
                "title": endpoint.title,
                "content_type": endpoint.content_type,
                "technology": list(endpoint.technology or []),
                "source": endpoint.source,
                "evidence_ids": list(endpoint.evidence_ids or []),
                "details_preview": _json_snippet(endpoint.details, 2000),
            }
            for endpoint in endpoints[:200]
        ],
        "findings": [
            {
                "id": finding.id,
                "title": finding.title,
                "severity": finding.severity,
                "description": finding.description[:2000],
                "cve_refs": list(finding.cve_refs or []),
                "cwe_refs": [finding.cwe] if finding.cwe else [],
                "cvss_score": finding.cvss_score,
                "asset_identifier": finding.asset_identifier,
                "port": finding.port,
                "protocol": finding.protocol,
                "service": finding.service,
                "source": finding.source,
                "source_name": finding.source_name,
                "evidence_ids": list(finding.evidence_ids or []),
                "details_preview": _json_snippet(finding.details, 3000),
            }
            for finding in findings[:150]
        ],
        "evidence": [
            {
                "id": evidence.id,
                "kind": evidence.kind,
                "filename": evidence.filename,
                "sha256": evidence.sha256,
                "size_bytes": evidence.size_bytes,
                "details_preview": _json_snippet(evidence.details, 6000),
            }
            for evidence in evidences[:100]
        ],
        "coverage": [
            {
                "method": item.method,
                "target": item.target,
                "port": item.port,
                "protocol": item.protocol,
                "status": item.status,
                "result_count": item.result_count,
            }
            for item in coverage[:200]
        ],
        "leads": [
            {
                "id": lead.id,
                "kind": lead.kind,
                "value": lead.value,
                "source": lead.source,
                "status": lead.status,
            }
            for lead in leads[:200]
        ],
        "research_items": [research_item_snapshot(item) for item in items],
        "fingerprint_texts": _collect_fingerprint_texts(snapshot, endpoints, findings, evidences),
    }


def derive_research_gaps(session: Session, project: AssessmentProject) -> list[dict[str, Any]]:
    snapshot = recon_service.recon_snapshot(session, project)
    findings = findings_service.list_findings(session, project_id=project.id)
    evidences = evidence_service.list_evidence(session, project_id=project.id)
    items = list_research_items(session, project_id=project.id)
    if (
        snapshot["asset_count"] == 0
        and snapshot["service_count"] == 0
        and snapshot["endpoint_count"] == 0
        and not findings
        and not evidences
    ):
        return [
            {
                "code": "no_recon_results",
                "severity": "medium",
                "message": "No recon assets, services, endpoints, findings, or evidence exist yet.",
            }
        ]
    gaps: list[dict[str, Any]] = []
    if not items:
        gaps.append(
            {
                "code": "research_not_started",
                "severity": "medium",
                "message": "Recon results have not been processed by research agents yet.",
            }
        )
    services_with_fingerprint = any(
        isinstance(service, dict) and (service.get("product") or service.get("version"))
        for service in snapshot["services"]
    )
    if services_with_fingerprint and not any(item.cve_refs for item in items):
        gaps.append(
            {
                "code": "cve_research_missing",
                "severity": "medium",
                "message": "Services have product/version fingerprints but no CVE "
                "research items exist.",
            }
        )
    exploitation_statuses = {"public_poc", "known_in_the_wild", "known_target"}
    if any(item.known_exploitation in exploitation_statuses for item in items) and not any(
        item.research_type == "exploitation" for item in items
    ):
        gaps.append(
            {
                "code": "exploitation_context_missing",
                "severity": "medium",
                "message": "Known-exploitation context has not been researched for matching items.",
            }
        )
    missing_evidence = sum(1 for item in items if not (item.evidence_ids or []))
    if missing_evidence:
        gaps.append(
            {
                "code": "research_evidence_missing",
                "severity": "low",
                "count": missing_evidence,
                "message": "Some research items lack supporting evidence references.",
            }
        )
    needs_review = sum(
        1 for item in items if item.validation_status in ("candidate", "needs_review")
    )
    if needs_review:
        gaps.append(
            {
                "code": "research_needs_review",
                "severity": "low",
                "count": needs_review,
                "message": "Some research items need analyst validation.",
            }
        )
    return gaps


def research_snapshot(session: Session, project: AssessmentProject) -> dict[str, Any]:
    items = list_research_items(session, project_id=project.id)
    by_type = Counter(item.research_type for item in items)
    by_severity = Counter(item.severity or "unknown" for item in items)
    by_confidence = Counter(item.confidence for item in items)
    by_validation = Counter(item.validation_status for item in items)
    by_exploitation = Counter(item.known_exploitation or "unknown" for item in items)
    cve_refs = sorted({cve for item in items for cve in (item.cve_refs or [])})
    cwe_refs = sorted({cwe for item in items for cwe in (item.cwe_refs or [])})
    return {
        "project_id": project.id,
        "item_count": len(items),
        "cve_count": len(cve_refs),
        "cwe_count": len(cwe_refs),
        "by_type": dict(sorted(by_type.items())),
        "by_severity": dict(sorted(by_severity.items())),
        "by_confidence": dict(sorted(by_confidence.items())),
        "by_validation": dict(sorted(by_validation.items())),
        "by_exploitation": dict(sorted(by_exploitation.items())),
        "items": [research_item_snapshot(item) for item in items],
        "gaps": derive_research_gaps(session, project),
    }


def research_planning_context(session: Session, project: AssessmentProject) -> dict[str, Any]:
    items = list_research_items(session, project_id=project.id)
    return {
        "research_item_count": len(items),
        "cve_count": len({cve for item in items for cve in (item.cve_refs or [])}),
        "exploitation_item_count": sum(1 for item in items if item.research_type == "exploitation"),
        "items": [
            {
                "id": item.id,
                "research_type": item.research_type,
                "title": item.title,
                "cve_refs": list(item.cve_refs or []),
                "severity": item.severity,
                "confidence": item.confidence,
                "known_exploitation": item.known_exploitation,
                "validation_status": item.validation_status,
                "asset_identifier": item.asset_identifier,
            }
            for item in items[:100]
        ],
        "gaps": derive_research_gaps(session, project),
    }


def update_research_validation(
    session: Session,
    *,
    actor_id: str,
    research_item_id: str,
    validation_status: str,
    note: str | None = None,
) -> ResearchItem:
    if validation_status not in RESEARCH_VALIDATION_STATUSES:
        raise ValidationError(
            f"validation_status must be one of {list(RESEARCH_VALIDATION_STATUSES)}",
            code="invalid_validation_status",
        )
    item = get_research_item(session, research_item_id)
    before = {
        "validation_status": item.validation_status,
        "validation_review": (item.details or {}).get("validation_review"),
    }
    review = {
        "status": validation_status,
        "note": note,
        "actor_id": actor_id,
        "reviewed_at": utcnow().isoformat(),
    }
    item.validation_status = validation_status
    details = dict(item.details or {})
    details["validation_review"] = review
    item.details = details
    item.last_seen = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="research.validation_updated",
        entity_type="research_item",
        entity_id=item.id,
        project_id=item.project_id,
        before=before,
        after={"validation_status": validation_status, "validation_review": review},
        details={"note": note},
    )
    session.commit()
    return item
