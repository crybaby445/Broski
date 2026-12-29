"""Deterministic vulnerability and exposure research knowledge matching."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

_TOMCAT_RE = re.compile(r"tomcat[\s/_-]*(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)
_HTTPD_RE = re.compile(r"(?:apache\s+)?httpd[\s/_-]*(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)
_VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")


@dataclass(frozen=True)
class ResearchCandidate:
    knowledge_key: str
    research_type: str
    title: str
    summary: str
    cve_refs: list[str] = field(default_factory=list)
    cwe_refs: list[str] = field(default_factory=list)
    severity: str | None = None
    cvss_score: float | None = None
    confidence: str = "medium"
    known_exploitation: str = "unknown"
    references: list[dict[str, str]] = field(default_factory=list)
    validation_steps: list[str] = field(default_factory=list)
    exploitation_context: str = ""
    asset_id: str | None = None
    asset_identifier: str | None = None
    port: int | None = None
    protocol: str | None = None
    service: str | None = None
    product: str | None = None
    version: str | None = None
    evidence_ids: list[str] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def item_kwargs(self) -> dict[str, Any]:
        return {
            "research_type": self.research_type,
            "title": self.title,
            "summary": self.summary,
            "cve_refs": list(self.cve_refs),
            "cwe_refs": list(self.cwe_refs),
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "confidence": self.confidence,
            "known_exploitation": self.known_exploitation,
            "references": list(self.references),
            "asset_id": self.asset_id,
            "asset_identifier": self.asset_identifier,
            "port": self.port,
            "protocol": self.protocol,
            "service": self.service,
            "product": self.product,
            "version": self.version,
            "evidence_ids": list(self.evidence_ids),
            "finding_ids": list(self.finding_ids),
            "details": {
                **self.details,
                "knowledge_key": self.knowledge_key,
                "validation_steps": list(self.validation_steps),
                "exploitation_context": self.exploitation_context,
            },
        }


def _version_tuple(version: str) -> tuple[int, int, int] | None:
    match = _VERSION_RE.search(version)
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3) or 0)


def _in_range(version: tuple[int, int, int], low: str, high: str) -> bool:
    low_tuple = _version_tuple(low)
    high_tuple = _version_tuple(high)
    if low_tuple is None or high_tuple is None:
        return False
    return low_tuple <= version <= high_tuple


def _dossier_text(dossier: dict[str, Any]) -> str:
    texts = [str(item) for item in dossier.get("fingerprint_texts", []) if item]
    return "\n".join(texts)


def _asset_identifier(dossier: dict[str, Any], asset_id: str | None) -> str | None:
    if not asset_id:
        return None
    for asset in dossier.get("assets", []):
        if isinstance(asset, dict) and asset.get("id") == asset_id:
            identifier = asset.get("identifier")
            if isinstance(identifier, str):
                return identifier
    return None


def _primary_asset(dossier: dict[str, Any]) -> tuple[str | None, str | None]:
    assets = dossier.get("assets", [])
    if len(assets) == 1 and isinstance(assets[0], dict):
        return assets[0].get("id"), assets[0].get("identifier")
    for asset in assets:
        if isinstance(asset, dict) and isinstance(asset.get("identifier"), str):
            return asset.get("id"), asset.get("identifier")
    return None, None


def _matching_ids(
    dossier: dict[str, Any], needle_groups: list[list[str]]
) -> tuple[list[str], list[str]]:
    finding_ids: list[str] = []
    evidence_ids: list[str] = []
    for finding in dossier.get("findings", []):
        if not isinstance(finding, dict):
            continue
        text = json.dumps(finding, sort_keys=True, default=str).lower()
        if any(
            all(token.lower() in text for token in group) for group in needle_groups
        ):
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
        if any(
            all(token.lower() in text for token in group) for group in needle_groups
        ):
            evidence_id = evidence.get("id")
            if isinstance(evidence_id, str):
                evidence_ids.append(evidence_id)
    return sorted(set(finding_ids)), sorted(set(evidence_ids))


def _finding_with_any(
    dossier: dict[str, Any], needles: tuple[str, ...]
) -> tuple[list[str], list[str]]:
    return _matching_ids(dossier, [[needle] for needle in needles])


def _service_for_text(
    dossier: dict[str, Any], pattern: str
) -> dict[str, Any] | None:
    regex = re.compile(pattern, re.IGNORECASE)
    for service in dossier.get("services", []):
        if not isinstance(service, dict):
            continue
        haystack = " ".join(
            str(service.get(key) or "")
            for key in ("service", "name", "product", "version")
        )
        if regex.search(haystack) or any(
            token in haystack.lower() for token in pattern.lower().split("|")
        ):
            return service
    return None


def _fallback_service(dossier: dict[str, Any]) -> dict[str, Any] | None:
    services = [
        service
        for service in dossier.get("services", [])
        if isinstance(service, dict) and service.get("port") is not None
    ]
    if not services:
        return None
    for service in services:
        if str(service.get("name") or "").lower() in ("http", "https"):
            return service
    return services[0]


def _tomcat_version(dossier: dict[str, Any]) -> tuple[str | None, dict[str, Any] | None]:
    service = _service_for_text(dossier, "tomcat")
    if service is not None:
        product = str(service.get("product") or service.get("name") or "Apache Tomcat")
        version = str(service.get("version") or "")
        match = _VERSION_RE.search(version)
        if match:
            version_text = match.group(0)
            if "tomcat" in product.lower() or "tomcat" in version.lower():
                return version_text, service
    match = _TOMCAT_RE.search(_dossier_text(dossier))
    if match:
        version = match.group(1)
        if service is None:
            service = _fallback_service(dossier)
        return version, service
    return None, service


def _httpd_version(dossier: dict[str, Any]) -> tuple[str | None, dict[str, Any] | None]:
    service = _service_for_text(dossier, "httpd")
    if service is not None:
        version = str(service.get("version") or "")
        match = _VERSION_RE.search(version)
        if match:
            return match.group(0), service
    match = _HTTPD_RE.search(_dossier_text(dossier))
    if match:
        if service is None:
            service = _fallback_service(dossier)
        return match.group(1), service
    return None, service


def _tomcat_context(
    dossier: dict[str, Any], service: dict[str, Any] | None
) -> dict[str, Any]:
    asset_id, primary_identifier = _primary_asset(dossier)
    if service is not None:
        identifier = _asset_identifier(dossier, service.get("asset_id")) or primary_identifier
        return {
            "asset_id": asset_id,
            "asset_identifier": identifier,
            "port": service.get("port"),
            "protocol": service.get("protocol"),
            "service": service.get("name"),
            "product": service.get("product") or "Apache Tomcat",
        }
    return {
        "asset_id": asset_id,
        "asset_identifier": primary_identifier,
        "port": None,
        "protocol": None,
        "service": None,
        "product": "Apache Tomcat",
    }


def _tomcat_version_candidates(dossier: dict[str, Any]) -> list[ResearchCandidate]:
    version_text, service = _tomcat_version(dossier)
    if version_text is None:
        return []
    version_tuple = _version_tuple(version_text)
    if version_tuple is None:
        return []
    context = _tomcat_context(dossier, service)
    _, evidence_ids = _matching_ids(
        dossier, [["tomcat"], [version_text]]
    )
    candidates: list[ResearchCandidate] = []
    if any(
        _in_range(version_tuple, low, high)
        for low, high in (
            ("7.0.0", "7.0.81"),
            ("8.0.0", "8.0.46"),
            ("8.5.0", "8.5.22"),
            ("9.0.0", "9.0.0"),
        )
    ):
        candidates.append(
            ResearchCandidate(
                knowledge_key="tomcat-cve-2017-12617",
                research_type="vulnerability",
                title=f"Apache Tomcat {version_text} affected by CVE-2017-12617",
                summary=(
                    f"Fingerprint indicates Apache Tomcat {version_text}, which is in the "
                    "affected ranges for CVE-2017-12617 (read-only bypass / JSP upload via "
                    "HTTP PUT when DefaultServlet readonly is false)."
                ),
                cve_refs=["CVE-2017-12617"],
                cwe_refs=["CWE-434"],
                severity="high",
                cvss_score=8.1,
                confidence="medium",
                known_exploitation="public_poc",
                references=[
                    {
                        "title": "NVD CVE-2017-12617",
                        "url": "https://nvd.nist.gov/vuln/detail/CVE-2017-12617",
                    },
                    {
                        "title": "Apache Tomcat 8 security page",
                        "url": "https://tomcat.apache.org/security-8.html",
                    },
                ],
                validation_steps=[
                    "Confirm the Tomcat version from an authenticated banner or response "
                    "fingerprint.",
                    "Review DefaultServlet readonly configuration and whether HTTP PUT is enabled.",
                    "Only run a non-destructive validation with explicit operator approval; "
                    "do not upload a persistent web shell.",
                ],
                exploitation_context=(
                    "Public proof-of-concept tooling and Metasploit modules exist for this "
                    "CVE class; exploitation requires the PUT-enabled DefaultServlet condition. "
                    "Treat external exploitation activity as plausible on exposed instances."
                ),
                evidence_ids=evidence_ids,
                finding_ids=[],
                details={
                    "affected_ranges": "7.0.0-7.0.81, 8.0.0-8.0.46, 8.5.0-8.5.22, 9.0.0",
                    "precondition": "DefaultServlet readonly=false and HTTP PUT accessible",
                },
                **context,
                version=version_text,
            )
        )
    if any(
        _in_range(version_tuple, low, high)
        for low, high in (
            ("7.0.23", "7.0.90"),
            ("8.5.0", "8.5.33"),
            ("9.0.0", "9.0.11"),
        )
    ):
        candidates.append(
            ResearchCandidate(
                knowledge_key="tomcat-cve-2018-11784",
                research_type="vulnerability",
                title=f"Apache Tomcat {version_text} affected by CVE-2018-11784",
                summary=(
                    f"Apache Tomcat {version_text} is in the affected range for "
                    "CVE-2018-11784, an open redirect via path normalization in the "
                    "default servlet."
                ),
                cve_refs=["CVE-2018-11784"],
                cwe_refs=["CWE-601"],
                severity="medium",
                cvss_score=6.1,
                confidence="medium",
                known_exploitation="unknown",
                references=[
                    {
                        "title": "NVD CVE-2018-11784",
                        "url": "https://nvd.nist.gov/vuln/detail/CVE-2018-11784",
                    },
                    {
                        "title": "Apache Tomcat 8 security page",
                        "url": "https://tomcat.apache.org/security-8.html",
                    },
                ],
                validation_steps=[
                    "Review redirect behavior for crafted path normalization inputs only "
                    "within authorized scope.",
                    "Confirm whether a reverse proxy or WAF normalizes paths before Tomcat.",
                ],
                exploitation_context=(
                    "Open redirects are useful for phishing and OAuth/token leakage chains; "
                    "no single public RCE exploit is implied by this entry."
                ),
                evidence_ids=evidence_ids,
                details={"affected_ranges": "7.0.23-7.0.90, 8.5.0-8.5.33, 9.0.0-9.0.11"},
                **context,
                version=version_text,
            )
        )
    if any(
        _in_range(version_tuple, low, high)
        for low, high in (
            ("7.0.0", "7.0.93"),
            ("8.5.0", "8.5.39"),
            ("9.0.0", "9.0.17"),
        )
    ):
        candidates.append(
            ResearchCandidate(
                knowledge_key="tomcat-cve-2019-0232",
                research_type="vulnerability",
                title=f"Apache Tomcat {version_text} in affected range for CVE-2019-0232",
                summary=(
                    f"Apache Tomcat {version_text} is in the affected range for "
                    "CVE-2019-0232 (CGI command injection on Windows when CGI is enabled). "
                    "OS and CGI configuration are not yet confirmed."
                ),
                cve_refs=["CVE-2019-0232"],
                cwe_refs=["CWE-78"],
                severity="high",
                cvss_score=8.1,
                confidence="low",
                known_exploitation="public_poc",
                references=[
                    {
                        "title": "NVD CVE-2019-0232",
                        "url": "https://nvd.nist.gov/vuln/detail/CVE-2019-0232",
                    },
                    {
                        "title": "Apache Tomcat 8 security page",
                        "url": "https://tomcat.apache.org/security-8.html",
                    },
                ],
                validation_steps=[
                    "Confirm host operating system and whether CGI servlet is enabled.",
                    "Review CGI enableCmdLineArguments and privileged account configuration.",
                    "Use only non-destructive validation with explicit operator approval.",
                ],
                exploitation_context=(
                    "Public proof-of-concept material exists, but exploitation requires "
                    "Windows hosting and CGI enablement."
                ),
                evidence_ids=evidence_ids,
                details={
                    "affected_ranges": "7.0.0-7.0.93, 8.5.0-8.5.39, 9.0.0-9.0.17",
                    "precondition": "Windows host with CGI servlet enabled",
                },
                **context,
                version=version_text,
            )
        )
    if any(
        _in_range(version_tuple, low, high)
        for low, high in (
            ("7.0.0", "7.0.99"),
            ("8.5.0", "8.5.50"),
            ("9.0.0", "9.0.30"),
        )
    ):
        candidates.append(
            ResearchCandidate(
                knowledge_key="tomcat-cve-2020-1938",
                research_type="vulnerability",
                title=f"Apache Tomcat {version_text} in affected range for CVE-2020-1938",
                summary=(
                    f"Apache Tomcat {version_text} is in the affected range for "
                    "CVE-2020-1938 (Ghostcat AJP file read/inclusion). The HTTP port alone "
                    "does not confirm an exposed AJP connector."
                ),
                cve_refs=["CVE-2020-1938"],
                cwe_refs=["CWE-22"],
                severity="critical",
                cvss_score=9.8,
                confidence="low",
                known_exploitation="public_poc",
                references=[
                    {
                        "title": "NVD CVE-2020-1938",
                        "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-1938",
                    },
                    {
                        "title": "Apache Tomcat 9 security page",
                        "url": "https://tomcat.apache.org/security-9.html",
                    },
                ],
                validation_steps=[
                    "Check whether an AJP connector is exposed within authorized scope.",
                    "Confirm Tomcat secret/requiredSecret configuration and AJP binding.",
                    "Do not expand scope to an AJP port that is not explicitly authorized.",
                ],
                exploitation_context=(
                    "Public PoCs and scanner modules exist for Ghostcat; exposure requires an "
                    "accessible AJP connector, not just the HTTP connector."
                ),
                evidence_ids=evidence_ids,
                details={
                    "affected_ranges": "7.0.0-7.0.99, 8.5.0-8.5.50, 9.0.0-9.0.30",
                    "precondition": "Exposed AJP connector (default 8009)",
                },
                **context,
                version=version_text,
            )
        )
    return candidates


def _httpd_candidates(dossier: dict[str, Any]) -> list[ResearchCandidate]:
    version_text, service = _httpd_version(dossier)
    if version_text is None:
        return []
    asset_id, primary_identifier = _primary_asset(dossier)
    identifier = (
        _asset_identifier(dossier, service.get("asset_id")) if service else None
    ) or primary_identifier
    port = service.get("port") if service else None
    protocol = service.get("protocol") if service else None
    if version_text == "2.4.49":
        return [
            ResearchCandidate(
                knowledge_key="httpd-cve-2021-41773",
                research_type="vulnerability",
                title="Apache HTTP Server 2.4.49 affected by CVE-2021-41773",
                summary=(
                    "Fingerprint indicates Apache HTTP Server 2.4.49, affected by path "
                    "traversal (and potential RCE with mod_cgi) in CVE-2021-41773."
                ),
                cve_refs=["CVE-2021-41773"],
                cwe_refs=["CWE-22"],
                severity="critical",
                cvss_score=9.8,
                confidence="medium",
                known_exploitation="public_poc",
                references=[
                    {
                        "title": "NVD CVE-2021-41773",
                        "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
                    }
                ],
                validation_steps=[
                    "Confirm version and whether mod_cgi/alias traversal is enabled.",
                    "Use only non-destructive validation within authorized scope and approval.",
                ],
                exploitation_context=(
                    "Widely exploited in the wild with public PoCs after disclosure."
                ),
                asset_identifier=identifier,
                port=port,
                protocol=protocol,
                service=service.get("name") if service else None,
                product="Apache HTTP Server",
                version=version_text,
                details={"asset_id": asset_id},
            )
        ]
    if version_text == "2.4.50":
        return [
            ResearchCandidate(
                knowledge_key="httpd-cve-2021-42013",
                research_type="vulnerability",
                title="Apache HTTP Server 2.4.50 affected by CVE-2021-42013",
                summary=(
                    "Fingerprint indicates Apache HTTP Server 2.4.50, an incomplete fix "
                    "for CVE-2021-41773 tracked as CVE-2021-42013."
                ),
                cve_refs=["CVE-2021-42013"],
                cwe_refs=["CWE-22"],
                severity="critical",
                cvss_score=9.8,
                confidence="medium",
                known_exploitation="public_poc",
                references=[
                    {
                        "title": "NVD CVE-2021-42013",
                        "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-42013",
                    }
                ],
                validation_steps=[
                    "Confirm version and whether mod_cgi/alias traversal is enabled.",
                    "Use only non-destructive validation within authorized scope and approval.",
                ],
                exploitation_context=(
                    "Public exploit code exists and exploitation was observed in the wild."
                ),
                asset_identifier=identifier,
                port=port,
                protocol=protocol,
                service=service.get("name") if service else None,
                product="Apache HTTP Server",
                version=version_text,
                details={"asset_id": asset_id},
            )
        ]
    return []


def match_vulnerability_knowledge(dossier: dict[str, Any]) -> list[ResearchCandidate]:
    candidates: list[ResearchCandidate] = []
    candidates.extend(_tomcat_version_candidates(dossier))
    candidates.extend(_httpd_candidates(dossier))
    return candidates


def _exposure_context(
    dossier: dict[str, Any],
    *,
    asset_identifier: str | None,
    finding_ids: list[str],
    evidence_ids: list[str],
) -> dict[str, Any]:
    asset_id: str | None = None
    port: int | None = None
    protocol: str | None = None
    service: str | None = None
    if asset_identifier:
        for asset in dossier.get("assets", []):
            if isinstance(asset, dict) and asset.get("identifier") == asset_identifier:
                asset_id = asset.get("id")
                break
        for service_item in dossier.get("services", []):
            if not isinstance(service_item, dict):
                continue
            if service_item.get("asset_id") == asset_id:
                port = service_item.get("port")
                protocol = service_item.get("protocol")
                service = service_item.get("name")
                break
    else:
        asset_id, asset_identifier = _primary_asset(dossier)
    return {
        "asset_id": asset_id,
        "asset_identifier": asset_identifier,
        "port": port,
        "protocol": protocol,
        "service": service,
        "finding_ids": finding_ids,
        "evidence_ids": evidence_ids,
    }


def _exposure_candidate(
    dossier: dict[str, Any],
    *,
    key: str,
    title: str,
    summary: str,
    needles: tuple[str, ...],
    severity: str,
    cwe_refs: list[str],
    confidence: str,
    known_exploitation: str,
    validation_steps: list[str],
    references: list[dict[str, str]],
    exploitation_context: str = "",
) -> ResearchCandidate | None:
    text = _dossier_text(dossier).lower()
    if not any(needle.lower() in text for needle in needles):
        return None
    finding_ids, evidence_ids = _finding_with_any(dossier, needles)
    asset_identifier: str | None = None
    for finding in dossier.get("findings", []):
        if isinstance(finding, dict) and finding.get("id") in finding_ids:
            asset_identifier = finding.get("asset_identifier")
            break
    if asset_identifier is None:
        _, asset_identifier = _primary_asset(dossier)
    context = _exposure_context(
        dossier,
        asset_identifier=asset_identifier,
        finding_ids=finding_ids,
        evidence_ids=evidence_ids,
    )
    return ResearchCandidate(
        knowledge_key=key,
        research_type="exposure",
        title=title,
        summary=summary,
        cwe_refs=cwe_refs,
        severity=severity,
        confidence=confidence,
        known_exploitation=known_exploitation,
        references=references,
        validation_steps=validation_steps,
        exploitation_context=exploitation_context,
        details={},
        **context,
    )


def match_exposure_patterns(dossier: dict[str, Any]) -> list[ResearchCandidate]:
    text = _dossier_text(dossier)
    lower = text.lower()
    candidates: list[ResearchCandidate] = []
    manager_needles = (
        "/manager/html",
        "/manager/status",
        "/host-manager/html",
        "/host-manager/status",
    )
    manager = _exposure_candidate(
        dossier,
        key="tomcat-manager-exposed",
        title="Apache Tomcat Manager / Host Manager interface exposed",
        summary=(
            "Tomcat management interfaces are referenced in recon results. These default "
            "interfaces are common attack targets and should be restricted to trusted "
            "administration networks with strong authentication."
        ),
        needles=manager_needles,
        severity="medium",
        cwe_refs=["CWE-284"],
        confidence="high" if any(n in lower for n in manager_needles) else "medium",
        known_exploitation="known_target",
        validation_steps=[
            "Confirm whether /manager and /host-manager are reachable without authentication.",
            "Review Tomcat users, roles, and remote address valve restrictions.",
            "Do not run credential guessing or brute-force attacks; they are prohibited.",
        ],
        references=[
            {
                "title": "Apache Tomcat Manager documentation",
                "url": "https://tomcat.apache.org/tomcat-8.5-doc/manager-howto.html",
            }
        ],
        exploitation_context=(
            "Exposed Tomcat manager interfaces are heavily targeted by scanners and "
            "credential-based attacks; exposure alone does not imply compromise."
        ),
    )
    if manager is not None:
        candidates.append(manager)

    examples = _exposure_candidate(
        dossier,
        key="tomcat-examples-exposed",
        title="Apache Tomcat example applications exposed",
        summary=(
            "Tomcat example applications (including sample JSP/servlet endpoints) are "
            "referenced in recon results. Examples are intended for development/demo use "
            "and increase attack surface."
        ),
        needles=("/examples/", "snoop.jsp", "examples/servlets"),
        severity="medium",
        cwe_refs=["CWE-200"],
        confidence="high",
        known_exploitation="none_known",
        validation_steps=[
            "Confirm which example paths are reachable and whether they expose request "
            "or server details.",
            "Remove or disable the examples web application in production.",
        ],
        references=[
            {
                "title": "Apache Tomcat examples",
                "url": "https://tomcat.apache.org/tomcat-8.5-doc/examples.html",
            }
        ],
        exploitation_context=(
            "Example applications are not a CVE by themselves but expose sample code and "
            "request debug endpoints."
        ),
    )
    if examples is not None:
        candidates.append(examples)

    docs = _exposure_candidate(
        dossier,
        key="tomcat-docs-exposed",
        title="Apache Tomcat documentation exposed",
        summary="Tomcat documentation/manager how-to pages are reachable on the target.",
        needles=("/docs/", "/manager/manager-howto.html"),
        severity="low",
        cwe_refs=["CWE-200"],
        confidence="high",
        known_exploitation="none_known",
        validation_steps=[
            "Review whether documentation exposure is expected for this environment.",
            "Restrict or remove bundled documentation in production.",
        ],
        references=[
            {
                "title": "Apache Tomcat documentation",
                "url": "https://tomcat.apache.org/tomcat-8.5-doc/",
            }
        ],
    )
    if docs is not None:
        candidates.append(docs)

    put = _exposure_candidate(
        dossier,
        key="http-put-method-enabled",
        title="HTTP PUT method enabled on web server",
        summary=(
            "Recon findings report HTTP PUT support. On Tomcat this can be related to "
            "CVE-2017-12617-class file upload risk when DefaultServlet readonly is false; "
            "validate configuration and authorization before drawing an exploitation conclusion."
        ),
        needles=(
            "http method 'put'",
            "http method \"put\"",
            "put method allows",
            "allows clients to save files",
        ),
        severity="high",
        cwe_refs=["CWE-434"],
        confidence="high",
        known_exploitation="public_poc",
        validation_steps=[
            "Confirm HTTP OPTIONS/Allow behavior and Tomcat DefaultServlet readonly configuration.",
            "Only perform a non-destructive PUT validation with explicit approval; do not "
            "leave uploaded files.",
            "Check whether an external proxy or WAF restricts PUT.",
        ],
        references=[
            {
                "title": "OWASP Web Security Testing Guide",
                "url": "https://owasp.org/www-project-web-security-testing-guide/",
            }
        ],
        exploitation_context=(
            "PUT-enabled default servlets have been used in known Tomcat exploitation chains; "
            "actual exploitability depends on configuration and file-write behavior."
        ),
    )
    if put is not None:
        candidates.append(put)

    header_patterns = (
        (
            "missing-content-security-policy",
            "Missing Content-Security-Policy header",
            ("content-security-policy",),
            "CWE-1021",
            "low",
            "Deploy a restrictive Content-Security-Policy appropriate to the application.",
        ),
        (
            "missing-x-content-type-options",
            "Missing X-Content-Type-Options header",
            ("x-content-type-options",),
            "CWE-693",
            "low",
            "Set X-Content-Type-Options: nosniff and verify static content types.",
        ),
        (
            "missing-permissions-policy",
            "Missing Permissions-Policy header",
            ("permissions-policy",),
            "CWE-693",
            "low",
            "Define a Permissions-Policy matching application feature requirements.",
        ),
        (
            "deprecated-x-frame-options",
            "Framing protection relies on deprecated or missing headers",
            ("x-frame-options", "frame-ancestors"),
            "CWE-1021",
            "low",
            "Use CSP frame-ancestors and retain X-Frame-Options for legacy clients.",
        ),
    )
    for key, title, needles, cwe, severity, remediation in header_patterns:
        header = _exposure_candidate(
            dossier,
            key=key,
            title=title,
            summary=(
                "Recon or scanner findings reference missing/weak HTTP security headers. "
                f"Recommended action: {remediation}"
            ),
            needles=needles,
            severity=severity,
            cwe_refs=[cwe],
            confidence="high",
            known_exploitation="none_known",
            validation_steps=[
                "Confirm headers on representative responses and error pages.",
                remediation,
            ],
            references=[
                {
                    "title": "OWASP Secure Headers Project",
                    "url": "https://owasp.org/www-project-secure-headers/",
                }
            ],
        )
        if header is not None:
            candidates.append(header)
    return candidates
