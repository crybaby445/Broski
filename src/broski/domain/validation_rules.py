"""Deterministic, non-exploitative validation rules for research items."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ValidationAssessment:
    verdict: str
    confidence: str
    rationale: str
    validation_method: str = "evidence_review"
    evidence_ids: list[str] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)


def _dossier_text(dossier: dict[str, Any]) -> str:
    return "\n".join(str(item) for item in dossier.get("fingerprint_texts", [])).lower()


def _item_details(item: Any) -> dict[str, Any]:
    details = getattr(item, "details", None)
    return details if isinstance(details, dict) else {}


def _item_evidence_ids(item: Any) -> list[str]:
    ids = getattr(item, "evidence_ids", None) or []
    return [str(evidence_id) for evidence_id in ids if isinstance(evidence_id, str)]


def _item_finding_ids(item: Any) -> list[str]:
    ids = getattr(item, "finding_ids", None) or []
    return [str(finding_id) for finding_id in ids if isinstance(finding_id, str)]


def _existing_ids(dossier: dict[str, Any]) -> tuple[set[str], set[str]]:
    evidence_ids: set[str] = set()
    finding_ids: set[str] = set()
    for item in dossier.get("evidence", []):
        if isinstance(item, dict) and isinstance(item.get("id"), str):
            evidence_ids.add(item["id"])
    for item in dossier.get("findings", []):
        if isinstance(item, dict) and isinstance(item.get("id"), str):
            finding_ids.add(item["id"])
    return evidence_ids, finding_ids


def _find_matches(
    dossier: dict[str, Any], needles: list[str]
) -> tuple[list[str], list[str]]:
    normalized = [needle.lower() for needle in needles if needle]
    if not normalized:
        return [], []
    finding_ids: list[str] = []
    evidence_ids: list[str] = []
    for finding in dossier.get("findings", []):
        if not isinstance(finding, dict):
            continue
        text = json.dumps(finding, sort_keys=True, default=str).lower()
        if any(needle in text for needle in normalized):
            finding_id = finding.get("id")
            if isinstance(finding_id, str):
                finding_ids.append(finding_id)
            for evidence_id in finding.get("evidence_ids", []) or []:
                if isinstance(evidence_id, str):
                    evidence_ids.append(evidence_id)
    for evidence in dossier.get("evidence", []):
        if not isinstance(evidence, dict):
            continue
        text = json.dumps(evidence, sort_keys=True, default=str).lower()
        if any(needle in text for needle in normalized):
            evidence_id = evidence.get("id")
            if isinstance(evidence_id, str):
                evidence_ids.append(evidence_id)
    return sorted(set(finding_ids)), sorted(set(evidence_ids))


def _evidence_headers(dossier: dict[str, Any]) -> list[tuple[str, dict[str, str]]]:
    results: list[tuple[str, dict[str, str]]] = []
    for evidence in dossier.get("evidence", []):
        if not isinstance(evidence, dict):
            continue
        evidence_id = evidence.get("id")
        if not isinstance(evidence_id, str):
            continue
        preview = evidence.get("details_preview")
        try:
            details = json.loads(preview) if isinstance(preview, str) else preview
        except (json.JSONDecodeError, TypeError, ValueError):
            details = None
        if not isinstance(details, dict):
            continue
        raw_headers = details.get("headers")
        if not isinstance(raw_headers, dict):
            continue
        headers = {str(key).lower(): str(value) for key, value in raw_headers.items()}
        results.append((evidence_id, headers))
    return results


def _header_signal(
    dossier: dict[str, Any], header_names: tuple[str, ...], *, framing: bool = False
) -> tuple[str, list[str]]:
    headers_list = _evidence_headers(dossier)
    if not headers_list:
        return "unknown", []
    present_ids: list[str] = []
    absent_ids: list[str] = []
    for evidence_id, headers in headers_list:
        present = False
        for name in header_names:
            if name in headers:
                if framing and name == "content-security-policy":
                    if "frame-ancestors" in headers[name].lower():
                        present = True
                else:
                    present = True
        if present:
            present_ids.append(evidence_id)
        else:
            absent_ids.append(evidence_id)
    if present_ids:
        return "present", present_ids
    if absent_ids:
        return "absent", absent_ids
    return "unknown", []


def _put_signal(dossier: dict[str, Any]) -> tuple[str, list[str], list[str]]:
    text = _dossier_text(dossier)
    finding_ids, evidence_ids = _find_matches(
        dossier,
        [
            "http method 'put'",
            'http method "put"',
            "put method allows",
            "allows clients to save files",
            "allow: put",
        ],
    )
    for evidence_id, headers in _evidence_headers(dossier):
        allow = headers.get("allow", "").lower()
        allowed_methods = {part.strip() for part in allow.split(",") if part.strip()}
        if "put" in allowed_methods and evidence_id not in evidence_ids:
            evidence_ids.append(evidence_id)
    if finding_ids or evidence_ids:
        return "present", finding_ids, sorted(evidence_ids)
    if ("405" in text or "method not allowed" in text) and "put" in text:
        return "absent", [], []
    return "unknown", [], []


def _version_fingerprint(
    item: Any, dossier: dict[str, Any]
) -> tuple[str, list[str], list[str]]:
    product = str(getattr(item, "product", None) or "").strip()
    version = str(getattr(item, "version", None) or "").strip()
    if not version:
        return "missing", [], []
    product_token = product.lower().split()[0] if product else ""
    matching_versions: list[str] = []
    for service in dossier.get("services", []):
        if not isinstance(service, dict):
            continue
        haystack = " ".join(
            str(service.get(key) or "")
            for key in ("name", "product", "version")
        ).lower()
        if product_token and product_token not in haystack:
            continue
        service_version = service.get("version")
        if isinstance(service_version, str) and service_version.strip():
            matching_versions.append(service_version.strip())
    evidence_ids = _item_evidence_ids(item)
    if version.lower() in _dossier_text(dossier):
        _, matched_evidence = _find_matches(dossier, [version])
        for evidence_id in matched_evidence:
            if evidence_id not in evidence_ids:
                evidence_ids.append(evidence_id)
        return "confirmed", sorted(set(evidence_ids)), matching_versions
    if matching_versions:
        if any(candidate == version for candidate in matching_versions):
            return "confirmed", sorted(set(evidence_ids)), matching_versions
        return "mismatch", sorted(set(evidence_ids)), matching_versions
    return "missing", sorted(set(evidence_ids)), matching_versions


def _linked_ids(
    item: Any, dossier: dict[str, Any], extra_evidence: list[str] | None = None
) -> tuple[list[str], list[str]]:
    existing_evidence, existing_findings = _existing_ids(dossier)
    evidence_ids = [
        evidence_id
        for evidence_id in [*_item_evidence_ids(item), *(extra_evidence or [])]
        if evidence_id in existing_evidence
    ]
    finding_ids = [
        finding_id
        for finding_id in _item_finding_ids(item)
        if finding_id in existing_findings
    ]
    return sorted(dict.fromkeys(evidence_ids)), sorted(dict.fromkeys(finding_ids))


def _header_exposure_assessment(item: Any, dossier: dict[str, Any]) -> ValidationAssessment | None:
    title = str(getattr(item, "title", "")).lower()
    header_map: list[tuple[tuple[str, ...], tuple[str, ...], bool]] = [
        (("content-security-policy", "csp"), ("content-security-policy",), False),
        (("x-content-type-options",), ("x-content-type-options",), False),
        (("permissions-policy",), ("permissions-policy",), False),
        (("framing protection", "x-frame-options"), ("x-frame-options",), True),
    ]
    for title_tokens, headers, framing in header_map:
        if not any(token in title for token in title_tokens):
            continue
        signal, header_evidence = _header_signal(dossier, headers, framing=framing)
        evidence_ids, finding_ids = _linked_ids(item, dossier, header_evidence)
        missing_tokens = [header for header in headers]
        matched_findings, matched_evidence = _find_matches(
            dossier,
            [
                *missing_tokens,
                "missing content-security-policy",
                "not set",
                "missing permissions-policy",
            ],
        )
        for finding_id in matched_findings:
            if finding_id not in finding_ids:
                finding_ids.append(finding_id)
        for evidence_id in matched_evidence:
            if evidence_id not in evidence_ids:
                evidence_ids.append(evidence_id)
        if signal == "present":
            return ValidationAssessment(
                verdict="refuted",
                confidence="high",
                rationale="Recon evidence headers include the expected security header.",
                evidence_ids=sorted(set(evidence_ids)),
                finding_ids=sorted(set(finding_ids)),
                details={"header_signal": signal, "headers_checked": list(headers)},
            )
        if signal == "absent" or finding_ids:
            return ValidationAssessment(
                verdict="confirmed",
                confidence="high" if signal == "absent" else "medium",
                rationale="Recon headers/findings confirm the expected security header is missing.",
                evidence_ids=sorted(set(evidence_ids)),
                finding_ids=sorted(set(finding_ids)),
                details={"header_signal": signal, "headers_checked": list(headers)},
            )
        return ValidationAssessment(
            verdict="inconclusive",
            confidence="low",
            rationale=(
                "No captured response headers confirm whether the security header is present."
            ),
            evidence_ids=sorted(set(evidence_ids)),
            finding_ids=sorted(set(finding_ids)),
            details={"header_signal": signal, "headers_checked": list(headers)},
        )
    return None


def _exposure_assessment(item: Any, dossier: dict[str, Any]) -> ValidationAssessment:
    header_result = _header_exposure_assessment(item, dossier)
    if header_result is not None:
        return header_result
    title = str(getattr(item, "title", "")).lower()
    key = str(_item_details(item).get("knowledge_key") or "").lower()
    if "put method" in title or "http-put" in key:
        signal, finding_ids, evidence_ids = _put_signal(dossier)
        if signal == "present":
            return ValidationAssessment(
                verdict="confirmed",
                confidence="high",
                rationale=(
                    "Recon/finding data and/or response Allow header confirms HTTP PUT is enabled."
                ),
                evidence_ids=evidence_ids,
                finding_ids=finding_ids,
                details={"put_signal": signal},
            )
        if signal == "absent":
            return ValidationAssessment(
                verdict="refuted",
                confidence="medium",
                rationale="Captured evidence indicates PUT is not allowed (405/not allowed).",
                evidence_ids=evidence_ids,
                finding_ids=finding_ids,
                details={"put_signal": signal},
            )
        return ValidationAssessment(
            verdict="inconclusive",
            confidence="low",
            rationale="No captured OPTIONS/Allow evidence confirms or refutes HTTP PUT support.",
            details={"put_signal": signal},
        )
    path_map: list[tuple[tuple[str, ...], tuple[str, ...]]] = [
        (
            ("manager",),
            ("/manager/html", "/manager/status", "/host-manager/html", "/host-manager/status"),
        ),
        (("example",), ("/examples/", "snoop.jsp", "/examples/servlets")),
        (("documentation", "docs"), ("/docs/", "/manager/manager-howto.html")),
    ]
    for title_tokens, needles in path_map:
        if any(token in title for token in title_tokens):
            finding_ids, evidence_ids = _find_matches(dossier, list(needles))
            evidence_ids, finding_ids_all = _linked_ids(item, dossier, evidence_ids)
            for finding_id in finding_ids:
                if finding_id not in finding_ids_all:
                    finding_ids_all.append(finding_id)
            if finding_ids_all or evidence_ids:
                return ValidationAssessment(
                    verdict="confirmed",
                    confidence="high",
                    rationale="Recon findings/evidence reference the exposed path(s).",
                    evidence_ids=evidence_ids,
                    finding_ids=sorted(set(finding_ids_all)),
                    details={"paths_checked": list(needles)},
                )
            if any(needle in _dossier_text(dossier) for needle in needles):
                return ValidationAssessment(
                    verdict="confirmed",
                    confidence="medium",
                    rationale="Recon text references the exposed path(s).",
                    evidence_ids=_item_evidence_ids(item),
                    finding_ids=_item_finding_ids(item),
                    details={"paths_checked": list(needles)},
                )
            return ValidationAssessment(
                verdict="inconclusive",
                confidence="low",
                rationale="No captured evidence confirms the exposed path is still reachable.",
                details={"paths_checked": list(needles)},
            )
    evidence_ids, finding_ids = _linked_ids(item, dossier)
    if evidence_ids or finding_ids:
        return ValidationAssessment(
            verdict="confirmed",
            confidence="medium",
            rationale="Linked recon findings/evidence support this exposure research item.",
            evidence_ids=evidence_ids,
            finding_ids=finding_ids,
        )
    return ValidationAssessment(
        verdict="inconclusive",
        confidence="low",
        rationale="No linked finding or evidence confirms this exposure research item.",
    )


def _vulnerability_assessment(item: Any, dossier: dict[str, Any]) -> ValidationAssessment:
    details = _item_details(item)
    cve_refs = " ".join(str(cve) for cve in (getattr(item, "cve_refs", None) or []))
    key = " ".join(
        part
        for part in (
            str(details.get("knowledge_key") or ""),
            cve_refs,
            str(getattr(item, "title", "") or ""),
        )
        if part
    ).lower()
    version_status, version_evidence, versions = _version_fingerprint(item, dossier)
    evidence_ids, finding_ids = _linked_ids(item, dossier, version_evidence)
    text = _dossier_text(dossier)
    preconditions: list[dict[str, Any]] = []
    if "http-put-file-write" in key:
        put_signal, put_findings, put_evidence = _put_signal(dossier)
        preconditions.append(
            {
                "name": "http_put_enabled",
                "met": put_signal == "present",
                "detail": put_signal,
            }
        )
        evidence_ids = sorted(set(evidence_ids) | set(put_evidence))
        finding_ids = sorted(set(finding_ids) | set(put_findings))
        if put_signal == "present":
            return ValidationAssessment(
                verdict="confirmed",
                confidence="high",
                rationale=(
                    "Recon evidence confirms HTTP PUT is accepted by the server, "
                    "establishing arbitrary file-write risk."
                ),
                evidence_ids=evidence_ids,
                finding_ids=finding_ids,
                details={"precondition_checks": preconditions},
            )
        if put_signal == "absent":
            return ValidationAssessment(
                verdict="refuted",
                confidence="medium",
                rationale="Captured evidence indicates HTTP PUT is not allowed.",
                evidence_ids=evidence_ids,
                finding_ids=finding_ids,
                details={"precondition_checks": preconditions},
            )
        return ValidationAssessment(
            verdict="inconclusive",
            confidence="low",
            rationale="No captured OPTIONS/Allow or PUT behavior evidence was found.",
            evidence_ids=evidence_ids,
            finding_ids=finding_ids,
            details={"precondition_checks": preconditions},
        )
    if version_status == "mismatch":
        return ValidationAssessment(
            verdict="refuted",
            confidence="medium",
            rationale=(
                "Observed service version differs from the research item fingerprint: "
                f"item={getattr(item, 'version', None)}, observed={', '.join(versions)}"
            ),
            evidence_ids=evidence_ids,
            finding_ids=finding_ids,
            details={"version_status": version_status, "observed_versions": versions},
        )
    if version_status != "confirmed":
        return ValidationAssessment(
            verdict="inconclusive",
            confidence="low",
            rationale="No captured product/version fingerprint confirms the affected version.",
            evidence_ids=evidence_ids,
            finding_ids=finding_ids,
            details={"version_status": version_status},
        )
    if "2025-24813" in key:
        put_signal, put_findings, put_evidence = _put_signal(dossier)
        session_evidence = any(
            token in text
            for token in (
                "session persistence",
                "persistentmanager",
                "filebasedsession",
                "partial put",
                "partialput",
                "deserialization",
            )
        )
        preconditions.extend(
            [
                {
                    "name": "http_put_enabled",
                    "met": put_signal == "present",
                    "detail": put_signal,
                },
                {
                    "name": "session_persistence_or_partial_put",
                    "met": session_evidence,
                    "detail": "observed" if session_evidence else "not_observed",
                },
            ]
        )
        evidence_ids = sorted(set(evidence_ids) | set(put_evidence))
        finding_ids = sorted(set(finding_ids) | set(put_findings))
        confirmed = put_signal == "present" and session_evidence
        return ValidationAssessment(
            verdict="confirmed" if confirmed else "inconclusive",
            confidence="high" if confirmed else "medium",
            rationale=(
                "Affected Tomcat version, HTTP PUT/write access, and session-persistence/"
                "partial-PUT evidence satisfy CVE-2025-24813 preconditions."
                if confirmed
                else "Affected Tomcat version is fingerprinted, but HTTP PUT and file-based "
                "session persistence/partial PUT preconditions are not both confirmed."
            ),
            evidence_ids=evidence_ids,
            finding_ids=finding_ids,
            details={"version_status": version_status, "precondition_checks": preconditions},
        )
    if "2024-50379" in key:
        put_signal, put_findings, put_evidence = _put_signal(dossier)
        case_insensitive = any(
            token in text
            for token in ("case-insensitive", "case insensitive", "windows host")
        )
        preconditions.extend(
            [
                {
                    "name": "http_put_enabled",
                    "met": put_signal == "present",
                    "detail": put_signal,
                },
                {
                    "name": "case_insensitive_filesystem",
                    "met": case_insensitive,
                    "detail": "observed" if case_insensitive else "not_observed",
                },
            ]
        )
        evidence_ids = sorted(set(evidence_ids) | set(put_evidence))
        finding_ids = sorted(set(finding_ids) | set(put_findings))
        confirmed = put_signal == "present" and case_insensitive
        return ValidationAssessment(
            verdict="confirmed" if confirmed else "inconclusive",
            confidence="high" if confirmed else "medium",
            rationale=(
                "Affected Tomcat version, HTTP PUT/write access, and case-insensitive "
                "filesystem evidence satisfy CVE-2024-50379 preconditions."
                if confirmed
                else "Affected Tomcat version is fingerprinted, but HTTP PUT and "
                "case-insensitive filesystem preconditions are not both confirmed."
            ),
            evidence_ids=evidence_ids,
            finding_ids=finding_ids,
            details={"version_status": version_status, "precondition_checks": preconditions},
        )
    if "2017-12617" in key:
        put_signal, put_findings, put_evidence = _put_signal(dossier)
        preconditions.append(
            {"name": "http_put_enabled", "met": put_signal == "present", "detail": put_signal}
        )
        evidence_ids = sorted(set(evidence_ids) | set(put_evidence))
        finding_ids = sorted(set(finding_ids) | set(put_findings))
        if put_signal == "present":
            return ValidationAssessment(
                verdict="confirmed",
                confidence="high",
                rationale=(
                    "Affected Apache Tomcat version is fingerprinted and recon findings "
                    "confirm HTTP PUT is enabled, satisfying the CVE-2017-12617 precondition."
                ),
                evidence_ids=evidence_ids,
                finding_ids=finding_ids,
                details={"version_status": version_status, "precondition_checks": preconditions},
            )
        return ValidationAssessment(
            verdict="inconclusive",
            confidence="medium",
            rationale=(
                "Affected Apache Tomcat version is fingerprinted, but HTTP PUT/default-servlet "
                "precondition is not confirmed by captured evidence; safe validation is required."
            ),
            evidence_ids=evidence_ids,
            finding_ids=finding_ids,
            details={"version_status": version_status, "precondition_checks": preconditions},
        )
    if "2018-11784" in key:
        has_behavior = any(
            token in text for token in ("open redirect", "cve-2018-11784")
        )
        preconditions.append(
            {
                "name": "redirect_behavior",
                "met": has_behavior,
                "detail": "observed" if has_behavior else "not_observed",
            }
        )
        return ValidationAssessment(
            verdict="confirmed" if has_behavior else "inconclusive",
            confidence="high" if has_behavior else "medium",
            rationale=(
                "Affected Tomcat version and redirect behavior evidence confirm CVE-2018-11784."
                if has_behavior
                else "Affected Tomcat version is fingerprinted; open-redirect behavior "
                "is not yet evidenced."
            ),
            evidence_ids=evidence_ids,
            finding_ids=finding_ids,
            details={"version_status": version_status, "precondition_checks": preconditions},
        )
    if "2019-0232" in key:
        has_windows = "windows" in text
        has_cgi = "cgi" in text
        preconditions.extend(
            [
                {
                    "name": "windows_host",
                    "met": has_windows,
                    "detail": "observed" if has_windows else "not_observed",
                },
                {
                    "name": "cgi_enabled",
                    "met": has_cgi,
                    "detail": "observed" if has_cgi else "not_observed",
                },
            ]
        )
        confirmed = has_windows and has_cgi
        return ValidationAssessment(
            verdict="confirmed" if confirmed else "inconclusive",
            confidence="high" if confirmed else "low",
            rationale=(
                "Affected Tomcat version on Windows with CGI evidence confirms CVE-2019-0232."
                if confirmed
                else "Affected Tomcat version is fingerprinted, but Windows/CGI "
                "preconditions are unconfirmed."
            ),
            evidence_ids=evidence_ids,
            finding_ids=finding_ids,
            details={"version_status": version_status, "precondition_checks": preconditions},
        )
    if "2020-1938" in key:
        has_ajp = any(token in text for token in ("ajp", "8009"))
        preconditions.append(
            {
                "name": "ajp_connector",
                "met": has_ajp,
                "detail": "observed" if has_ajp else "not_observed",
            }
        )
        return ValidationAssessment(
            verdict="confirmed" if has_ajp else "inconclusive",
            confidence="high" if has_ajp else "low",
            rationale=(
                "Affected Tomcat version and AJP connector evidence confirm CVE-2020-1938."
                if has_ajp
                else "Affected Tomcat version is fingerprinted, but an exposed AJP "
                "connector is not confirmed."
            ),
            evidence_ids=evidence_ids,
            finding_ids=finding_ids,
            details={"version_status": version_status, "precondition_checks": preconditions},
        )
    preconditions.append(
        {
            "name": "behavioral_confirmation",
            "met": False,
            "detail": "affected version only; targeted non-destructive validation needed",
        }
    )
    return ValidationAssessment(
        verdict="inconclusive",
        confidence="medium",
        rationale=(
            "Affected product version is fingerprinted; vulnerability behavior is not yet "
            "directly confirmed."
        ),
        evidence_ids=evidence_ids,
        finding_ids=finding_ids,
        details={"version_status": version_status, "precondition_checks": preconditions},
    )


def _exploitation_assessment(
    item: Any,
    dossier: dict[str, Any],
    parent_results: dict[str, ValidationAssessment],
) -> ValidationAssessment:
    details = _item_details(item)
    parent_id = details.get("related_research_item_id")
    parent: ValidationAssessment | None = None
    if isinstance(parent_id, str):
        parent = parent_results.get(parent_id)
    evidence_ids, finding_ids = _linked_ids(item, dossier)
    if parent is None:
        return ValidationAssessment(
            verdict="inconclusive",
            confidence="low",
            rationale=(
                "Exploitation context depends on a parent research item that has not "
                "been validated."
            ),
            evidence_ids=evidence_ids,
            finding_ids=finding_ids,
        )
    verdict = parent.verdict if parent.verdict in ("confirmed", "refuted") else "inconclusive"
    details_payload = {
        "derived_from_parent": True,
        "parent_verdict": parent.verdict,
        "parent_details": parent.details,
    }
    return ValidationAssessment(
        verdict=verdict,
        confidence=parent.confidence,
        rationale=f"Derived from parent research validation ({parent.verdict}): {parent.rationale}",
        evidence_ids=sorted(set(evidence_ids) | set(parent.evidence_ids)),
        finding_ids=sorted(set(finding_ids) | set(parent.finding_ids)),
        details=details_payload,
    )


def assess_research_item(
    item: Any,
    dossier: dict[str, Any],
    parent_results: dict[str, ValidationAssessment] | None = None,
) -> ValidationAssessment:
    research_type = str(getattr(item, "research_type", "") or "").lower()
    if research_type == "exploitation":
        return _exploitation_assessment(item, dossier, parent_results or {})
    if research_type == "exposure":
        return _exposure_assessment(item, dossier)
    if research_type == "vulnerability":
        return _vulnerability_assessment(item, dossier)
    evidence_ids, finding_ids = _linked_ids(item, dossier)
    if evidence_ids or finding_ids:
        return ValidationAssessment(
            verdict="needs_review",
            confidence="low",
            rationale=(
                "Linked records exist, but no deterministic confirmation rule applies "
                "to this research type."
            ),
            evidence_ids=evidence_ids,
            finding_ids=finding_ids,
        )
    return ValidationAssessment(
        verdict="inconclusive",
        confidence="low",
        rationale="No evidence or deterministic confirmation rule is available.",
    )


def precondition_checks(item: Any, dossier: dict[str, Any]) -> list[dict[str, Any]]:
    assessment = assess_research_item(item, dossier)
    details = assessment.details or {}
    checks = details.get("precondition_checks")
    if isinstance(checks, list):
        return [check for check in checks if isinstance(check, dict)]
    if details.get("version_status"):
        return [
            {
                "name": "product_version_fingerprint",
                "met": details.get("version_status") == "confirmed",
                "detail": details.get("version_status"),
            }
        ]
    if details.get("header_signal"):
        return [
            {
                "name": "security_header_presence",
                "met": details.get("header_signal") == "absent",
                "detail": details.get("header_signal"),
            }
        ]
    if details.get("put_signal"):
        return [
            {
                "name": "http_put_signal",
                "met": details.get("put_signal") == "present",
                "detail": details.get("put_signal"),
            }
        ]
    return checks if isinstance(checks, list) else []
