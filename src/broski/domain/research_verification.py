"""Strict critic/verifier for LLM-proposed research candidates.

This layer never generates hypotheses. It only accepts candidates that are
schema-valid, cite known recon evidence/findings, and ground every CVE claim in
the supplied intel records. Rejected candidates are reported with a reason.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from broski.domain.intel import IntelQueryResult, IntelRecord
from broski.domain.research_context import ResearchContext

_ALLOWED_TYPES = {"vulnerability", "exploitation", "exposure", "correlation", "validation"}
_ALLOWED_SEVERITIES = {"info", "low", "medium", "high", "critical"}
_ALLOWED_EXPLOITATION = {
    "none_known",
    "public_poc",
    "known_in_the_wild",
    "known_target",
    "unknown",
}
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_CWE_RE = re.compile(r"^CWE-\d+$", re.IGNORECASE)


@dataclass
class VerificationResult:
    accepted: list[dict[str, Any]] = field(default_factory=list)
    rejected: list[dict[str, Any]] = field(default_factory=list)


def _string_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


def _references(value: Any) -> tuple[list[dict[str, str]], str | None]:
    if value is None:
        return [], None
    if not isinstance(value, list):
        return [], "invalid_references"
    references: list[dict[str, str]] = []
    for item in value:
        if isinstance(item, str) and item.strip():
            title = item.strip()
            url = ""
        elif isinstance(item, dict):
            title = str(item.get("title") or item.get("name") or "").strip()
            url = str(item.get("url") or item.get("link") or "").strip()
        else:
            return [], "invalid_references"
        if url and not url.startswith(("http://", "https://")):
            return [], "invalid_reference_url"
        if not title and not url:
            continue
        references.append({"title": title or url, "url": url})
    return references, None


def _reference_urls(record: IntelRecord) -> set[str]:
    urls: set[str] = set()
    for reference in record.references:
        url = str(reference.get("url") or "").strip().rstrip("/").lower()
        if url:
            urls.add(url)
    return urls


def _merge_references(
    current: list[dict[str, str]], extra: list[dict[str, str]]
) -> list[dict[str, str]]:
    merged: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for reference in [*current, *extra]:
        key = (
            str(reference.get("title") or "").strip(),
            str(reference.get("url") or "").strip(),
        )
        if key in seen:
            continue
        seen.add(key)
        merged.append(
            {
                "title": key[0] or key[1],
                "url": key[1],
            }
        )
    return merged


def _reject(
    rejected: list[dict[str, Any]], raw: Any, reason: str, *, detail: str = ""
) -> None:
    title = str(raw.get("title") or "")[:200] if isinstance(raw, dict) else ""
    rejected.append({"reason": reason, "detail": detail, "title": title})


def _candidate_context(
    raw: dict[str, Any],
    context: ResearchContext,
    intel_records: list[IntelRecord],
) -> tuple[dict[str, Any] | None, str | None]:
    service_id = raw.get("service_id")
    if service_id is not None and (
        not isinstance(service_id, str) or service_id not in context.service_ids
    ):
        return None, "unknown_service_id"
    asset_id = raw.get("asset_id")
    if asset_id is not None and (
        not isinstance(asset_id, str) or asset_id not in context.asset_ids
    ):
        return None, "unknown_asset_id"
    service: dict[str, Any] | None = None
    if isinstance(service_id, str):
        service = context.service_by_id.get(service_id)
    elif asset_id is None:
        for record in intel_records:
            if len(record.matched_services) == 1:
                service = record.matched_services[0]
                break
        if service is None and len(context.service_by_id) == 1:
            service = next(iter(context.service_by_id.values()))
    if service is None and isinstance(asset_id, str):
        for candidate in context.service_by_id.values():
            if candidate.get("asset_id") == asset_id:
                service = candidate
                break
    context_fields = context.service_context(service)
    if isinstance(asset_id, str):
        context_fields["asset_id"] = asset_id
    asset_identifier = raw.get("asset_identifier")
    if isinstance(asset_identifier, str) and asset_identifier.strip():
        if context.asset_identifiers and asset_identifier not in set(
            context.asset_identifiers.values()
        ):
            return None, "unknown_asset_identifier"
        context_fields["asset_identifier"] = asset_identifier.strip()
    for key in ("port", "protocol", "product", "version"):
        value = raw.get(key)
        if key == "port":
            if isinstance(value, int) and not isinstance(value, bool):
                context_fields["port"] = value
        elif isinstance(value, str) and value.strip():
            context_fields[key] = value.strip()
    raw_service = raw.get("service")
    if isinstance(raw_service, str) and raw_service.strip():
        context_fields["service"] = raw_service.strip()
    return context_fields, None


def _intel_for_candidate(
    raw: dict[str, Any],
    cve_refs: list[str],
    intel: IntelQueryResult,
) -> tuple[list[IntelRecord] | None, IntelRecord | None, str | None]:
    record_by_id = intel.record_by_id()
    record_by_cve = intel.record_by_cve()
    raw_intel_id = raw.get("intel_id")
    provided_record: IntelRecord | None = None
    if raw_intel_id is not None:
        if not isinstance(raw_intel_id, str) or raw_intel_id.strip().lower() not in record_by_id:
            return None, None, "unknown_intel_id"
        provided_record = record_by_id[raw_intel_id.strip().lower()]
    records: list[IntelRecord] = []
    if provided_record is not None:
        records.append(provided_record)
    for cve in cve_refs:
        record = record_by_cve.get(cve)
        if record is None:
            return None, None, f"ungrounded_cve:{cve}"
        if record not in records:
            records.append(record)
    if (
        provided_record is not None
        and cve_refs
        and provided_record.cve_id
        and provided_record.cve_id.upper() not in cve_refs
    ):
        return None, None, "intel_cve_mismatch"
    return records, provided_record, None


def verify_research_candidates(
    raw_items: Any,
    *,
    context: ResearchContext,
    default_research_type: str,
) -> VerificationResult:
    result = VerificationResult()
    if not isinstance(raw_items, list):
        result.rejected.append(
            {
                "reason": "invalid_candidate_list",
                "detail": "items must be a JSON list",
                "title": "",
            }
        )
        return result
    seen: set[tuple[str, tuple[str, ...], str, str]] = set()
    for raw in raw_items:
        if not isinstance(raw, dict):
            _reject(result.rejected, raw, "invalid_candidate")
            continue
        title = str(raw.get("title") or "").strip()[:500]
        if not title:
            _reject(result.rejected, raw, "missing_title")
            continue
        raw_type = str(raw.get("research_type") or default_research_type).strip().lower()
        if raw_type not in _ALLOWED_TYPES:
            _reject(result.rejected, raw, "invalid_research_type")
            continue
        summary = str(
            raw.get("summary")
            or raw.get("rationale")
            or raw.get("description")
            or ""
        ).strip()[:4000]
        if not summary:
            _reject(result.rejected, raw, "missing_summary")
            continue
        cves = sorted(
            {
                cve.upper()
                for cve in _string_list(raw.get("cve_refs"))
                if _CVE_RE.fullmatch(cve)
            }
        )
        if len(cves) != len(
            {
                cve.upper()
                for cve in _string_list(raw.get("cve_refs"))
                if cve.strip()
            }
        ):
            _reject(result.rejected, raw, "invalid_cve_reference")
            continue
        cwes = sorted(
            {
                cwe.upper()
                for cwe in _string_list(raw.get("cwe_refs"))
                if _CWE_RE.fullmatch(cwe)
            }
        )
        if len(cwes) != len(
            {
                cwe.upper()
                for cwe in _string_list(raw.get("cwe_refs"))
                if cwe.strip()
            }
        ):
            _reject(result.rejected, raw, "invalid_cwe_reference")
            continue
        intel_records, provided_record, intel_error = _intel_for_candidate(
            raw, cves, context.intel
        )
        if intel_error is not None or intel_records is None:
            _reject(result.rejected, raw, intel_error or "ungrounded_intel")
            continue
        if raw_type == "vulnerability" and cves and not intel_records:
            _reject(result.rejected, raw, "ungrounded_cve")
            continue
        references, ref_error = _references(raw.get("references"))
        if ref_error is not None:
            _reject(result.rejected, raw, ref_error)
            continue
        if intel_records:
            intel_refs: list[dict[str, str]] = []
            for record in intel_records:
                intel_refs.extend(record.references)
            if cves:
                cited_urls = {
                    reference["url"].rstrip("/").lower()
                    for reference in references
                    if reference.get("url")
                }
                allowed_urls = set().union(
                    *(_reference_urls(record) for record in intel_records)
                )
                if not cited_urls & allowed_urls:
                    _reject(result.rejected, raw, "missing_intel_citation")
                    continue
            references = _merge_references(references, intel_refs)
        raw_evidence_ids = _string_list(raw.get("evidence_ids"))
        raw_finding_ids = _string_list(raw.get("finding_ids"))
        evidence_ids = sorted(set(raw_evidence_ids))
        finding_ids = sorted(set(raw_finding_ids))
        if any(item not in context.evidence_ids for item in evidence_ids):
            _reject(result.rejected, raw, "unknown_evidence_id")
            continue
        if any(item not in context.finding_ids for item in finding_ids):
            _reject(result.rejected, raw, "unknown_finding_id")
            continue
        related_id = raw.get("related_research_item_id")
        if raw_type == "exploitation" and (
            not isinstance(related_id, str)
            or related_id not in context.research_item_ids
        ):
            _reject(result.rejected, raw, "missing_or_unknown_parent_research")
            continue
        parent_grounded = False
        if isinstance(related_id, str):
            for existing in context.dossier.get("research_items", []):
                if (
                    isinstance(existing, dict)
                    and existing.get("id") == related_id
                    and (
                        existing.get("evidence_ids")
                        or existing.get("finding_ids")
                    )
                ):
                    parent_grounded = True
                    break
        if (
            raw_type in ("vulnerability", "exposure")
            and not evidence_ids
            and not finding_ids
        ):
            _reject(result.rejected, raw, "missing_evidence_or_finding_link")
            continue
        if (
            raw_type == "exploitation"
            and not evidence_ids
            and not finding_ids
            and not parent_grounded
        ):
            _reject(result.rejected, raw, "missing_evidence_or_parent_link")
            continue
        context_fields, context_error = _candidate_context(
            raw, context, intel_records
        )
        if context_error is not None or context_fields is None:
            _reject(result.rejected, raw, context_error or "invalid_context")
            continue
        service_id_value = context_fields.pop("service_id", None)
        key = (
            raw_type,
            tuple(cves),
            str(provided_record.record_id if provided_record else ""),
            title.lower(),
        )
        if key in seen:
            _reject(result.rejected, raw, "duplicate_candidate")
            continue
        seen.add(key)
        raw_severity = str(raw.get("severity") or "").strip().lower()
        severity = raw_severity if raw_severity in _ALLOWED_SEVERITIES else None
        raw_exploitation = str(
            raw.get("known_exploitation") or "unknown"
        ).strip().lower()
        known_exploitation = (
            raw_exploitation
            if raw_exploitation in _ALLOWED_EXPLOITATION
            else "unknown"
        )
        raw_cvss = raw.get("cvss_score")
        cvss_score: float | None = None
        if (
            isinstance(raw_cvss, int | float)
            and not isinstance(raw_cvss, bool)
            and 0.0 <= float(raw_cvss) <= 10.0
        ):
            cvss_score = round(float(raw_cvss), 2)
        raw_confidence = str(raw.get("confidence") or "").strip().lower()
        intel_record = provided_record or (intel_records[0] if intel_records else None)
        knowledge_key = (
            intel_record.record_id if intel_record is not None else None
        )
        if not severity and intel_record is not None and intel_record.severity:
            severity = intel_record.severity
        if cvss_score is None and intel_record is not None:
            cvss_score = intel_record.cvss_score
        for record in intel_records:
            if not cwes and record.cwe_refs:
                cwes = sorted(set(cwes) | set(record.cwe_refs))
            if known_exploitation == "unknown" and record.known_exploitation:
                known_exploitation = record.known_exploitation
        details = {
            "llm_generated": True,
            "llm_confidence": raw_confidence or "unknown",
            "rationale": str(raw.get("rationale") or summary).strip(),
            "validation_steps": _string_list(raw.get("validation_steps")),
            "exploitation_context": str(
                raw.get("exploitation_context") or ""
            ).strip(),
            "source_refs": _string_list(raw.get("source_refs")),
            "intel_id": intel_record.record_id if intel_record is not None else None,
            "intel_provider": context.intel.provider,
            "intel_status": context.intel.status,
            "intel_preconditions": (
                [dict(item) for item in intel_record.preconditions]
                if intel_record is not None
                else []
            ),
            "verification": {
                "status": "verified",
                "checks": [
                    "schema_valid",
                    "evidence_or_finding_linked",
                    "intel_grounded" if intel_record is not None else "no_intel_claim",
                    "references_valid",
                ],
            },
        }
        if isinstance(service_id_value, str):
            details["service_id"] = service_id_value
        if isinstance(related_id, str):
            details["related_research_item_id"] = related_id
        if knowledge_key:
            details["knowledge_key"] = knowledge_key
        result.accepted.append(
            {
                "research_type": raw_type,
                "title": title,
                "summary": summary,
                "cve_refs": cves,
                "cwe_refs": cwes,
                "severity": severity,
                "cvss_score": cvss_score,
                "confidence": "low",
                "known_exploitation": known_exploitation,
                "validation_status": "needs_review",
                "references": references,
                "evidence_ids": evidence_ids,
                "finding_ids": finding_ids,
                **context_fields,
                "details": details,
            }
        )
    return result
