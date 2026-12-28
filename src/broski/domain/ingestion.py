"""CSV/JSON scanner report ingestion with normalization and deduplication."""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.core.errors import ValidationError
from broski.db.models import Finding, utcnow
from broski.domain import projects as project_service
from broski.domain.audit import record_audit_event
from broski.domain.evidence import create_evidence
from broski.domain.inventory import upsert_asset

MAX_REPORT_BYTES = 10 * 1024 * 1024

TITLE_ALIASES = ("title", "name", "vulnerability", "finding", "issue")
DESCRIPTION_ALIASES = ("description", "details", "summary", "description_text")
SEVERITY_ALIASES = ("severity", "risk", "level")
CWE_ALIASES = ("cwe", "cwe_id", "cwe_ref", "cwe_refs")
CVE_ALIASES = ("cve", "cve_id", "cves", "cve_refs", "references")
CVSS_SCORE_ALIASES = ("cvss_score", "cvss", "cvss3_score", "score", "cvss3")
CVSS_VECTOR_ALIASES = ("cvss_vector", "vector", "cvss3_vector")
ASSET_ALIASES = ("asset", "host", "target", "hostname", "ip", "asset_identifier")
PORT_ALIASES = ("port", "ports")
PROTOCOL_ALIASES = ("protocol", "proto")
SERVICE_ALIASES = ("service", "service_name", "component")
SOURCE_ALIASES = ("source", "scanner", "tool")
EVIDENCE_ALIASES = ("evidence", "proof", "evidence_text", "output")
ASSET_CRITICALITY_ALIASES = ("asset_criticality", "criticality")
EXPOSURE_ALIASES = ("exposure", "exposure_context")
BUSINESS_IMPACT_ALIASES = ("business_impact", "impact", "business_impact_context")

SEVERITY_ALIASES_MAP = {
    "informational": "info",
    "informative": "info",
    "info": "info",
    "low": "low",
    "medium": "medium",
    "moderate": "medium",
    "med": "medium",
    "high": "high",
    "critical": "critical",
    "crit": "critical",
}
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


@dataclass(frozen=True)
class IngestionSummary:
    evidence_id: str
    report_format: str
    records_total: int
    findings_created: int
    findings_deduplicated: int
    finding_ids: list[str]


@dataclass
class _NormalizedRecord:
    title: str
    description: str
    severity: str
    cwe: str | None
    cwe_refs: list[str]
    cve_refs: list[str]
    cvss_score: float | None
    cvss_vector: str | None
    asset_identifier: str | None
    asset_kind: str | None
    port: int | None
    protocol: str | None
    service: str | None
    source_name: str | None
    evidence_text: str | None
    asset_criticality: str | None
    exposure: str | None
    business_impact: str | None
    warnings: list[str] = field(default_factory=list)
    raw_record: dict[str, Any] = field(default_factory=dict)


def _normalize_key(key: object) -> str:
    return str(key).strip().lower().replace(" ", "_").replace("-", "_")


def _get(record: dict[str, Any], aliases: tuple[str, ...]) -> Any:
    normalized = {_normalize_key(key): value for key, value in record.items()}
    for alias in aliases:
        key = _normalize_key(alias)
        if key in normalized and normalized[key] not in (None, ""):
            return normalized[key]
    return None


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        return ", ".join(_as_text(item) for item in value if item is not None)
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True, default=str)
    return str(value).strip()


def _extract_cves(value: Any) -> list[str]:
    text = _as_text(value)
    matches = {match.group(0).upper() for match in CVE_RE.finditer(text)}
    return sorted(matches)


def _extract_cwes(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        text = ",".join(_as_text(item) for item in value)
    else:
        text = _as_text(value)
    matches = [match.group(0).upper() for match in CWE_RE.finditer(text)]
    if not matches and text.strip().isdigit():
        matches = [f"CWE-{text.strip()}"]
    unique: list[str] = []
    for match in matches:
        if match not in unique:
            unique.append(match)
    return unique


def _parse_cvss_score(value: Any) -> tuple[float | None, str | None]:
    if value is None or value == "":
        return None, None
    try:
        parsed = float(str(value).strip())
    except ValueError:
        return None, f"Invalid CVSS score '{value}' ignored"
    if not 0.0 <= parsed <= 10.0:
        return None, f"Out-of-range CVSS score '{value}' ignored"
    return round(parsed, 2), None


def _parse_port(value: Any) -> tuple[int | None, str | None]:
    if value is None or value == "":
        return None, None
    try:
        parsed = int(str(value).strip())
    except ValueError:
        return None, f"Invalid port '{value}' ignored"
    if not 1 <= parsed <= 65535:
        return None, f"Out-of-range port '{value}' ignored"
    return parsed, None


def _derive_severity(cvss_score: float | None) -> str:
    if cvss_score is None:
        return "info"
    if cvss_score >= 9.0:
        return "critical"
    if cvss_score >= 7.0:
        return "high"
    if cvss_score >= 4.0:
        return "medium"
    if cvss_score > 0.0:
        return "low"
    return "info"


def _normalize_severity(
    raw: Any, cvss_score: float | None
) -> tuple[str, str | None]:
    text = _as_text(raw).lower()
    if not text:
        return _derive_severity(cvss_score), None
    mapped = SEVERITY_ALIASES_MAP.get(text)
    if mapped is not None:
        return mapped, None
    return (
        _derive_severity(cvss_score),
        f"Unknown severity '{raw}' replaced with derived severity",
    )


def _normalize_record(record: dict[str, Any], index: int) -> _NormalizedRecord:
    warnings: list[str] = []
    title = _as_text(_get(record, TITLE_ALIASES))
    description = _as_text(_get(record, DESCRIPTION_ALIASES))
    if not title and not description:
        raise ValidationError(
            f"Record {index} has neither title nor description",
            code="invalid_report_record",
        )
    if not title:
        title = description[:120]

    cvss_score, cvss_warning = _parse_cvss_score(_get(record, CVSS_SCORE_ALIASES))
    if cvss_warning:
        warnings.append(cvss_warning)
    severity, severity_warning = _normalize_severity(
        _get(record, SEVERITY_ALIASES), cvss_score
    )
    if severity_warning:
        warnings.append(severity_warning)

    cwe_refs = _extract_cwes(_get(record, CWE_ALIASES))
    cve_refs = _extract_cves(_get(record, CVE_ALIASES))
    cvss_vector_raw = _as_text(_get(record, CVSS_VECTOR_ALIASES))
    cvss_vector = cvss_vector_raw[:255] if cvss_vector_raw else None

    asset_value = _get(record, ASSET_ALIASES)
    asset_criticality = _as_text(_get(record, ASSET_CRITICALITY_ALIASES)).lower() or None
    exposure = _as_text(_get(record, EXPOSURE_ALIASES)).lower() or None
    identifier: str | None
    if isinstance(asset_value, dict):
        identifier = _as_text(
            _get(asset_value, ("identifier", "id", "name", "host", "ip"))
        ) or None
        if not asset_criticality:
            asset_criticality = (
                _as_text(_get(asset_value, ASSET_CRITICALITY_ALIASES)).lower() or None
            )
        if not exposure:
            exposure = _as_text(_get(asset_value, EXPOSURE_ALIASES)).lower() or None
    else:
        identifier = _as_text(asset_value) or None

    port_raw = _get(record, PORT_ALIASES)
    if isinstance(asset_value, dict) and port_raw is None:
        port_raw = _get(asset_value, PORT_ALIASES)
    port, port_warning = _parse_port(port_raw)
    if port_warning:
        warnings.append(port_warning)

    protocol_raw = _as_text(_get(record, PROTOCOL_ALIASES)).lower()
    if not protocol_raw and isinstance(asset_value, dict):
        protocol_raw = _as_text(_get(asset_value, PROTOCOL_ALIASES)).lower()
    protocol = protocol_raw[:16] or None
    service = _as_text(_get(record, SERVICE_ALIASES))[:100] or None
    source_name = _as_text(_get(record, SOURCE_ALIASES))[:255] or None
    evidence_text = _as_text(_get(record, EVIDENCE_ALIASES)) or None
    business_impact = _as_text(_get(record, BUSINESS_IMPACT_ALIASES)).lower() or None

    asset_kind: str | None = None
    if identifier:
        try:
            ipaddress.ip_address(identifier)
        except ValueError:
            asset_kind = "domain"
        else:
            asset_kind = "ip"

    return _NormalizedRecord(
        title=title[:500],
        description=description[:10000],
        severity=severity,
        cwe=cwe_refs[0] if cwe_refs else None,
        cwe_refs=cwe_refs,
        cve_refs=cve_refs,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        asset_identifier=identifier,
        asset_kind=asset_kind,
        port=port,
        protocol=protocol,
        service=service,
        source_name=source_name,
        evidence_text=evidence_text,
        asset_criticality=asset_criticality,
        exposure=exposure,
        business_impact=business_impact,
        warnings=warnings,
        raw_record=record,
    )


def parse_report(filename: str, content: bytes) -> tuple[str, list[dict[str, Any]]]:
    if not content:
        raise ValidationError("Report file is empty", code="invalid_report_format")
    if len(content) > MAX_REPORT_BYTES:
        raise ValidationError(
            f"Report exceeds maximum size of {MAX_REPORT_BYTES} bytes",
            code="invalid_report_format",
        )
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValidationError(
            "Report must be UTF-8 encoded", code="invalid_report_format"
        ) from exc
    suffix = Path(filename or "").suffix.lower()
    stripped = text.lstrip()
    if suffix == ".json" or stripped.startswith(("{", "[")):
        report_format = "json"
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValidationError(
                f"Invalid JSON report: {exc}", code="invalid_report_format"
            ) from exc
        if isinstance(parsed, list):
            records = parsed
        elif isinstance(parsed, dict) and isinstance(parsed.get("findings"), list):
            records = parsed["findings"]
        elif isinstance(parsed, dict):
            records = [parsed]
        else:
            raise ValidationError(
                "JSON report must be a list or an object containing a findings list",
                code="invalid_report_format",
            )
        if not all(isinstance(record, dict) for record in records):
            raise ValidationError(
                "Every JSON report record must be an object",
                code="invalid_report_format",
            )
        return report_format, [dict(record) for record in records]

    report_format = "csv"
    try:
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames:
            raise ValidationError(
                "CSV report has no header row", code="invalid_report_format"
            )
        records = [
            {str(key): value for key, value in row.items() if key is not None}
            for row in reader
            if any((value or "").strip() for value in row.values())
        ]
    except csv.Error as exc:
        raise ValidationError(
            f"Invalid CSV report: {exc}", code="invalid_report_format"
        ) from exc
    if not records:
        raise ValidationError(
            "CSV report contains no records", code="invalid_report_format"
        )
    return report_format, records


def _fingerprint(record: _NormalizedRecord) -> str:
    parts = [
        record.title.lower(),
        (record.cwe or "").lower(),
        "|".join(record.cve_refs),
        (record.asset_identifier or "").lower(),
        str(record.port or ""),
        (record.protocol or "").lower(),
        (record.service or "").lower(),
    ]
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def ingest_report(
    session: Session,
    *,
    data_dir: Path,
    actor_id: str,
    project_id: str,
    filename: str,
    content: bytes,
) -> IngestionSummary:
    project = project_service.get_project(session, project_id)
    report_format, raw_records = parse_report(filename, content)
    normalized = [
        _normalize_record(record, index)
        for index, record in enumerate(raw_records, start=1)
    ]

    report_filename = filename or f"report.{report_format}"
    report_evidence = create_evidence(
        session,
        project_id=project.id,
        job_id=None,
        kind=f"ingested_report_{report_format}",
        filename=report_filename,
        content=content,
        data_dir=data_dir,
        details={"format": report_format, "record_count": len(normalized)},
    )

    findings_created = 0
    findings_deduplicated = 0
    finding_ids: list[str] = []

    for index, record in enumerate(normalized, start=1):
        record_evidence_ids = [report_evidence.id]
        if record.evidence_text:
            proof_evidence = create_evidence(
                session,
                project_id=project.id,
                job_id=None,
                kind="ingested_proof",
                filename=f"finding-proof-{index}.txt",
                content=record.evidence_text.encode("utf-8"),
                data_dir=data_dir,
                details={"report_filename": report_filename, "record_index": index},
            )
            record_evidence_ids.append(proof_evidence.id)

        asset_id: str | None = None
        if record.asset_identifier and record.asset_kind:
            asset_details: dict[str, Any] = {}
            if record.asset_criticality:
                asset_details["criticality"] = record.asset_criticality
            if record.exposure:
                asset_details["exposure"] = record.exposure
            asset = upsert_asset(
                session,
                project_id=project.id,
                identifier=record.asset_identifier,
                kind=record.asset_kind,
                details=asset_details,
            )
            asset_id = asset.id

        fingerprint = _fingerprint(record)
        source_name = record.source_name or report_filename
        details: dict[str, Any] = {
            "report_filename": report_filename,
            "report_format": report_format,
            "record_index": index,
            "warnings": list(record.warnings),
            "conflicts": [],
            "sources": [source_name],
            "original_record": record.raw_record,
            "cwe_refs": record.cwe_refs,
        }
        if record.evidence_text:
            details["evidence_text"] = record.evidence_text[:2000]
        if record.asset_criticality:
            details["asset_criticality"] = record.asset_criticality
        if record.exposure:
            details["exposure"] = record.exposure
        if record.business_impact:
            details["business_impact"] = record.business_impact

        existing = session.scalars(
            select(Finding).where(
                Finding.project_id == project.id,
                Finding.dedupe_fingerprint == fingerprint,
            )
        ).first()

        if existing is not None:
            findings_deduplicated += 1
            existing_evidence_ids = list(existing.evidence_ids or [])
            for evidence_id in record_evidence_ids:
                if evidence_id not in existing_evidence_ids:
                    existing_evidence_ids.append(evidence_id)
            existing.evidence_ids = existing_evidence_ids
            existing.cve_refs = sorted(set(existing.cve_refs or []) | set(record.cve_refs))

            merged_details = dict(existing.details or {})
            conflicts = list(merged_details.get("conflicts") or [])
            if existing.severity != record.severity:
                conflicts.append(
                    {
                        "field": "severity",
                        "existing": existing.severity,
                        "incoming": record.severity,
                        "source": source_name,
                    }
                )
                if SEVERITY_ORDER[record.severity] > SEVERITY_ORDER[existing.severity]:
                    existing.severity = record.severity
            if record.cvss_score is not None:
                if existing.cvss_score is None:
                    existing.cvss_score = record.cvss_score
                elif abs(existing.cvss_score - record.cvss_score) > 0.05:
                    conflicts.append(
                        {
                            "field": "cvss_score",
                            "existing": existing.cvss_score,
                            "incoming": record.cvss_score,
                            "source": source_name,
                        }
                    )
                    existing.cvss_score = max(existing.cvss_score, record.cvss_score)
            if record.cwe and existing.cwe and record.cwe != existing.cwe:
                conflicts.append(
                    {
                        "field": "cwe",
                        "existing": existing.cwe,
                        "incoming": record.cwe,
                        "source": source_name,
                    }
                )
            elif record.cwe and not existing.cwe:
                existing.cwe = record.cwe
            if not existing.description and record.description:
                existing.description = record.description
            merged_details["conflicts"] = conflicts
            merged_details["sources"] = sorted(
                set(merged_details.get("sources") or [source_name]) | {source_name}
            )
            merged_warnings = list(merged_details.get("warnings") or [])
            for warning in record.warnings:
                if warning not in merged_warnings:
                    merged_warnings.append(warning)
            merged_details["warnings"] = merged_warnings
            existing.details = merged_details
            existing.dedupe_count = existing.dedupe_count + 1
            existing.updated_at = utcnow()
            session.flush()
            record_audit_event(
                session,
                actor_id=actor_id,
                action="finding.deduplicated",
                entity_type="finding",
                entity_id=existing.id,
                project_id=project.id,
                details={
                    "fingerprint": fingerprint,
                    "source": source_name,
                    "conflicts": conflicts,
                },
            )
            if existing.id not in finding_ids:
                finding_ids.append(existing.id)
            continue

        finding = Finding(
            project_id=project.id,
            title=record.title,
            description=record.description,
            severity=record.severity,
            cwe=record.cwe,
            cve_refs=record.cve_refs,
            cvss_score=record.cvss_score,
            cvss_vector=record.cvss_vector,
            asset_id=asset_id,
            asset_identifier=record.asset_identifier,
            port=record.port,
            protocol=record.protocol,
            service=record.service,
            source=f"ingest_{report_format}",
            source_name=source_name,
            evidence_ids=record_evidence_ids,
            validation_status="unverified",
            dedupe_fingerprint=fingerprint,
            dedupe_count=1,
            details=details,
        )
        session.add(finding)
        session.flush()
        findings_created += 1
        finding_ids.append(finding.id)
        record_audit_event(
            session,
            actor_id=actor_id,
            action="finding.created",
            entity_type="finding",
            entity_id=finding.id,
            project_id=project.id,
            details={
                "title": finding.title,
                "severity": finding.severity,
                "fingerprint": fingerprint,
                "source": source_name,
            },
        )

    record_audit_event(
        session,
        actor_id=actor_id,
        action="report.ingested",
        entity_type="evidence",
        entity_id=report_evidence.id,
        project_id=project.id,
        details={
            "format": report_format,
            "filename": report_filename,
            "sha256": report_evidence.sha256,
            "records_total": len(normalized),
            "findings_created": findings_created,
            "findings_deduplicated": findings_deduplicated,
        },
    )
    session.commit()
    return IngestionSummary(
        evidence_id=report_evidence.id,
        report_format=report_format,
        records_total=len(normalized),
        findings_created=findings_created,
        findings_deduplicated=findings_deduplicated,
        finding_ids=finding_ids,
    )
