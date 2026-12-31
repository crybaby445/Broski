"""Report generation, approval/publication workflow, and Markdown rendering."""

from __future__ import annotations

import html
import re
from collections import Counter
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.core.errors import (
    BroskiError,
    ConfirmationRequiredError,
    NotFoundError,
    ValidationError,
)
from broski.db.models import Evidence, Finding, Report, utcnow
from broski.domain import evidence as evidence_service
from broski.domain import exploitation as exploitation_service
from broski.domain import findings as findings_service
from broski.domain import inventory as inventory_service
from broski.domain import jobs as job_service
from broski.domain import projects as project_service
from broski.domain import recon as recon_service
from broski.domain import research as research_service
from broski.domain import validation as validation_service
from broski.domain.assessments import effective_project
from broski.domain.audit import record_audit_event

REPORT_TYPES = ("technical", "executive", "attack_surface", "risk", "remediation")
REPORT_LABELS = {
    "technical": "Technical Penetration Testing Report",
    "executive": "Executive Summary Report",
    "attack_surface": "Attack Surface Summary",
    "risk": "Risk Assessment Report",
    "remediation": "Remediation Report",
}
PRIORITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
FLAGGED_STATUSES = ("unverified", "needs_review")
REMEDIATION_BY_CWE = {
    "CWE-22": (
        "Canonicalize paths, enforce an allowlisted base directory, and reject traversal input."
    ),
    "CWE-78": "Avoid shell interpretation; use fixed argument lists and allowlisted executables.",
    "CWE-79": (
        "Apply context-aware output encoding and enforce a restrictive Content-Security-Policy."
    ),
    "CWE-89": "Use parameterized queries or ORM bindings and restrict database privileges.",
    "CWE-119": "Apply bounds-safe memory handling, compiler hardening, and memory-safe libraries.",
    "CWE-287": "Enforce strong authentication, MFA where appropriate, and secure session handling.",
    "CWE-352": "Require anti-CSRF tokens and SameSite cookies for state-changing requests.",
    "CWE-434": (
        "Restrict file types and sizes, validate content, and store uploads outside the webroot."
    ),
    "CWE-502": "Avoid deserializing untrusted data; use safe data formats and type allowlists.",
    "CWE-918": (
        "Enforce URL allowlists, reject internal/metadata addresses, and re-check redirects."
    ),
}


def _priority_for_finding(finding: Finding) -> tuple[str, float]:
    risk = finding.risk_assessment
    if risk is not None:
        return risk.computed_priority, risk.computed_score
    severity = finding.severity if finding.severity in PRIORITY_ORDER else "info"
    return severity, 0.0


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    def key(finding: Finding) -> tuple[int, float, str]:
        priority, score = _priority_for_finding(finding)
        return (PRIORITY_ORDER.get(priority, 0), score, finding.title.lower())

    return sorted(findings, key=key, reverse=True)


def _flagged_findings(findings: list[Finding]) -> list[Finding]:
    return [
        finding
        for finding in _sort_findings(findings)
        if finding.validation_status in FLAGGED_STATUSES
    ]


def _remediation_for(finding: Finding) -> str:
    if finding.cwe and finding.cwe in REMEDIATION_BY_CWE:
        return REMEDIATION_BY_CWE[finding.cwe]
    if finding.cve_refs:
        return "Apply vendor patches or documented mitigations for the referenced CVEs and re-test."
    priority, _ = _priority_for_finding(finding)
    if priority in ("critical", "high"):
        return (
            "Prioritize validation and remediation; restrict exposure until the weakness is fixed."
        )
    if priority == "medium":
        return "Validate the weakness, schedule remediation, and add regression checks."
    return "Review the finding, confirm relevance, and apply hardening where appropriate."


def _escape_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    text = text.replace("|", "\\|").replace("\n", " ").strip()
    return text or "-"


def _markdown_table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    lines = [
        "| " + " | ".join(_escape_cell(header) for header in headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(_escape_cell(cell) for cell in row) + " |")
    return lines


def _asset_label(finding: Finding) -> str:
    parts: list[str] = []
    if finding.asset_identifier:
        parts.append(finding.asset_identifier)
    if finding.port is not None:
        parts.append(f"{finding.port}/{finding.protocol or 'tcp'}")
    if finding.service:
        parts.append(finding.service)
    return " ".join(parts) or "unspecified"


def _header_lines(
    *,
    title: str,
    project: Any,
    report_type: str,
    actor_id: str,
    generated_at: datetime,
    flagged: list[Finding],
) -> list[str]:
    lines = [f"# {title}", ""]
    lines.append(f"- **Project:** {project.name}")
    if project.client:
        lines.append(f"- **Client:** {project.client}")
    lines.append(f"- **Report type:** {REPORT_LABELS.get(report_type, report_type)}")
    lines.append(f"- **Generated by:** {actor_id}")
    lines.append(f"- **Generated at:** {generated_at.isoformat()}")
    lines.append("")
    if flagged:
        lines.append(
            f"> **Validation warning:** {len(flagged)} finding(s) are unverified or need "
            "review and should be confirmed before relying on this report."
        )
        lines.append("")
    return lines


def _authorization_lines(project: Any) -> list[str]:
    project = effective_project(project)
    lines = ["## Authorization and scope", ""]
    authorization = project.authorization
    if authorization is None:
        lines.append("No authorization record is present.")
        lines.append("")
    else:
        lines.append(f"- **Authorizer:** {authorization.authorizer}")
        lines.append(f"- **Approval reference:** {authorization.approval_reference}")
        lines.append(
            f"- **Authorized targets:** {', '.join(authorization.authorized_targets or [])}"
        )
        if authorization.document_filename:
            lines.append(
                f"- **Authorization document:** {authorization.document_filename} "
                f"(sha256: `{authorization.document_sha256}`)"
            )
        lines.append("")

    if project.scope_rules:
        rows = [
            [
                rule.action,
                f"{rule.target_type}:{rule.target_value}",
                ", ".join(str(port) for port in rule.ports or []) or "any",
                ", ".join(rule.protocols or []) or "any",
                ", ".join(rule.methods or []) or "all authorized",
            ]
            for rule in project.scope_rules
        ]
        lines.extend(_markdown_table(["Action", "Target", "Ports", "Protocols", "Methods"], rows))
        lines.append("")
    else:
        lines.append("No scope rules are configured.")
        lines.append("")
    return lines


def _inventory_lines(assets: list[Any], services: list[Any]) -> list[str]:
    lines = ["## Assets and services", ""]
    if assets:
        asset_rows = []
        for asset in assets:
            details = asset.details or {}
            asset_rows.append(
                [
                    asset.identifier,
                    asset.kind,
                    details.get("criticality", "unknown"),
                    details.get("exposure", "unknown"),
                ]
            )
        lines.extend(_markdown_table(["Asset", "Kind", "Criticality", "Exposure"], asset_rows))
    else:
        lines.append("No assets recorded.")
    lines.append("")

    if services:
        asset_by_id = {asset.id: asset.identifier for asset in assets}
        service_rows = [
            [
                asset_by_id.get(service.asset_id, service.asset_id),
                service.port,
                service.protocol,
                service.name or "unknown",
                service.product or "",
                service.version or "",
            ]
            for service in services
        ]
        lines.extend(
            _markdown_table(
                ["Asset", "Port", "Protocol", "Service", "Product", "Version"],
                service_rows,
            )
        )
    else:
        lines.append("No services recorded.")
    lines.append("")
    return lines


def _flagged_lines(flagged: list[Finding]) -> list[str]:
    lines = ["## Unverified or needs-review findings", ""]
    if not flagged:
        lines.append("No flagged findings.")
        lines.append("")
        return lines
    rows = []
    for finding in flagged:
        priority, score = _priority_for_finding(finding)
        rows.append(
            [
                finding.title,
                finding.validation_status,
                f"{priority} ({score:.2f})",
                _asset_label(finding),
            ]
        )
    lines.extend(_markdown_table(["Finding", "Validation", "Priority", "Asset"], rows))
    lines.append("")
    return lines


def _evidence_lines(evidences: list[Evidence]) -> list[str]:
    lines = ["## Evidence index", ""]
    if not evidences:
        lines.append("No evidence artifacts recorded.")
        lines.append("")
        return lines
    rows = [
        [
            evidence.id,
            evidence.kind,
            evidence.filename,
            f"`{evidence.sha256}`",
            evidence.validation_status,
        ]
        for evidence in evidences
    ]
    lines.extend(
        _markdown_table(["Evidence ID", "Kind", "Filename", "SHA-256", "Validation"], rows)
    )
    lines.append("")
    return lines


def _recon_lines(recon_data: dict[str, Any]) -> list[str]:
    lines = ["## Reconnaissance summary", ""]
    endpoints = recon_data.get("endpoints", [])
    coverage = recon_data.get("coverage", [])
    leads = recon_data.get("leads", [])
    gaps = recon_data.get("gaps", [])
    lines.append(f"- **Endpoints recorded:** {len(endpoints)}")
    lines.append(f"- **Discovery leads:** {len(leads)}")
    lines.append(f"- **Coverage rows:** {len(coverage)}")
    lines.append("")
    if coverage:
        rows = [
            [
                item.get("method", ""),
                item.get("target", ""),
                item.get("port") if item.get("port") is not None else "-",
                item.get("status", ""),
                item.get("result_count", 0),
            ]
            for item in coverage[:50]
        ]
        lines.extend(_markdown_table(["Method", "Target", "Port", "Status", "Results"], rows))
        lines.append("")
    if endpoints:
        rows = [
            [
                item.get("url", ""),
                item.get("status_code") if item.get("status_code") is not None else "-",
                item.get("title") or "",
                ", ".join(item.get("technology", []) or []),
            ]
            for item in endpoints[:50]
        ]
        lines.extend(_markdown_table(["Endpoint", "Status", "Title", "Technology"], rows))
        lines.append("")
    if leads:
        rows = [
            [
                lead.get("kind", ""),
                lead.get("value", ""),
                lead.get("source") or "",
                lead.get("status", ""),
            ]
            for lead in leads[:50]
        ]
        lines.extend(_markdown_table(["Lead kind", "Value", "Source", "Status"], rows))
        lines.append("")
    if gaps:
        lines.append("### Recon gaps")
        lines.append("")
        for gap in gaps:
            lines.append(f"- **{gap.get('code', 'gap')}:** {gap.get('message', '')}")
        lines.append("")
    else:
        lines.extend(["No recon coverage gaps identified.", ""])
    return lines


def _research_lines(research_data: dict[str, Any]) -> list[str]:
    items = research_data.get("items", [])
    gaps = research_data.get("gaps", [])
    lines = ["## Research intelligence", ""]
    lines.append(f"- **Research items:** {len(items)}")
    cves = sorted({cve for item in items for cve in (item.get("cve_refs") or [])})
    lines.append(f"- **CVE references:** {', '.join(cves) if cves else 'none'}")
    exploitation_count = sum(1 for item in items if item.get("research_type") == "exploitation")
    lines.append(f"- **Exploitation context items:** {exploitation_count}")
    lines.append("")
    if items:
        rows = [
            [
                item.get("research_type") or "",
                item.get("title") or "",
                item.get("severity") or "-",
                ", ".join(item.get("cve_refs") or []) or "-",
                ", ".join(item.get("cwe_refs") or []) or "-",
                item.get("confidence") or "",
                item.get("known_exploitation") or "-",
                item.get("validation_status") or "",
            ]
            for item in items[:100]
        ]
        lines.extend(
            _markdown_table(
                [
                    "Type",
                    "Research item",
                    "Severity",
                    "CVEs",
                    "CWEs",
                    "Confidence",
                    "Exploitation",
                    "Validation",
                ],
                rows,
            )
        )
        lines.append("")
        for item in items[:50]:
            lines.extend([f"### {item.get('title', 'Research item')}", ""])
            if item.get("summary"):
                lines.extend([str(item.get("summary")), ""])
            details = item.get("details") or {}
            steps = details.get("validation_steps") if isinstance(details, dict) else None
            if isinstance(steps, list) and steps:
                lines.append("**Validation steps:**")
                for step in steps:
                    lines.append(f"- {step}")
                lines.append("")
            context_text = (
                details.get("exploitation_context") if isinstance(details, dict) else None
            )
            if isinstance(context_text, str) and context_text:
                lines.extend([f"**Exploitation context:** {context_text}", ""])
    else:
        lines.extend(["No research items recorded.", ""])
    if gaps:
        lines.append("### Research gaps")
        lines.append("")
        for gap in gaps:
            lines.append(f"- **{gap.get('code', 'gap')}:** {gap.get('message', '')}")
        lines.append("")
    return lines


def _validation_lines(validation_data: dict[str, Any]) -> list[str]:
    records = validation_data.get("records", [])
    gaps = validation_data.get("gaps", [])
    by_verdict = validation_data.get("by_verdict", {})
    lines = ["## Validation summary", ""]
    lines.append(f"- **Validation records:** {len(records)}")
    lines.append(
        "- **Verdicts:** "
        + (
            ", ".join(f"{key}={value}" for key, value in sorted(by_verdict.items()))
            if by_verdict
            else "none"
        )
    )
    lines.append("")
    if records:
        rows = [
            [
                record.get("verdict") or "",
                record.get("research_title") or "",
                record.get("confidence") or "",
                record.get("validation_method") or "",
                record.get("rationale") or "",
            ]
            for record in records[:100]
        ]
        lines.extend(
            _markdown_table(
                ["Verdict", "Research item", "Confidence", "Method", "Rationale"],
                rows,
            )
        )
        lines.append("")
    else:
        lines.extend(["No validation records recorded.", ""])
    if gaps:
        lines.append("### Validation gaps")
        lines.append("")
        for gap in gaps:
            lines.append(f"- **{gap.get('code', 'gap')}:** {gap.get('message', '')}")
        lines.append("")
    return lines


def _exploitation_lines(exploitation_data: dict[str, Any]) -> list[str]:
    requests = exploitation_data.get("requests", [])
    by_status = exploitation_data.get("by_status", {})
    mode = exploitation_data.get("mode", "copilot")
    lines = ["## Exploitation summary", ""]
    lines.append(f"- **Mode:** {mode}")
    lines.append(f"- **Exploitation requests:** {len(requests)}")
    lines.append(
        "- **Statuses:** "
        + (
            ", ".join(f"{key}={value}" for key, value in sorted(by_status.items()))
            if by_status
            else "none"
        )
    )
    lines.append("")
    if requests:
        rows = [
            [
                request.get("status") or "",
                request.get("outcome") or "",
                request.get("action") or "",
                request.get("target") or "",
                request.get("title") or "",
            ]
            for request in requests[:100]
        ]
        lines.extend(
            _markdown_table(
                ["Status", "Outcome", "Catalog PoC", "Target", "Request"],
                rows,
            )
        )
        lines.append("")
    else:
        lines.extend(["No exploitation requests recorded.", ""])
    artifact_executions = exploitation_data.get("artifact_executions") or []
    if artifact_executions:
        lines.extend(["### Approved artifact executions", ""])
        rows = [
            [
                item.get("title") or "",
                ", ".join(item.get("cve_refs") or []) or "-",
                str(item.get("sha256") or "")[:12],
                f"{item.get('target') or ''}:{item.get('port') or ''}",
                str(item.get("status") or ""),
                str(item.get("evidence_id") or ""),
            ]
            for item in artifact_executions[:100]
        ]
        lines.extend(
            _markdown_table(
                ["Research item", "CVEs", "Artifact", "Target", "Status", "Evidence"],
                rows,
            )
        )
        lines.append("")
    blocked = exploitation_data.get("blocked_reasons") or []
    if blocked:
        lines.extend(["### Exploitation blocked / skipped reasons", ""])
        rows = [
            [
                item.get("title") or "",
                ", ".join(item.get("cve_refs") or []) or "-",
                str(item.get("reason") or ""),
            ]
            for item in blocked[:100]
        ]
        lines.extend(_markdown_table(["Research item", "CVEs", "Reason"], rows))
        lines.append("")
    return lines


def _build_technical(
    *,
    header: list[str],
    project: Any,
    assets: list[Any],
    services: list[Any],
    findings: list[Finding],
    evidences: list[Evidence],
    flagged: list[Finding],
    recon_data: dict[str, Any] | None = None,
    research_data: dict[str, Any] | None = None,
    validation_data: dict[str, Any] | None = None,
    exploitation_data: dict[str, Any] | None = None,
) -> str:
    lines = [*header, *_authorization_lines(project), *_inventory_lines(assets, services)]
    if recon_data is not None:
        lines.extend(_recon_lines(recon_data))
    if research_data is not None:
        lines.extend(_research_lines(research_data))
    if validation_data is not None:
        lines.extend(_validation_lines(validation_data))
    if exploitation_data is not None:
        lines.extend(_exploitation_lines(exploitation_data))
    lines.extend(["## Findings", ""])
    if not findings:
        lines.extend(["No findings recorded.", ""])
    for index, finding in enumerate(_sort_findings(findings), start=1):
        priority, score = _priority_for_finding(finding)
        risk = finding.risk_assessment
        details = finding.details or {}
        lines.extend([f"### {index}. {finding.title}", ""])
        lines.append(f"- **Severity:** {finding.severity}")
        lines.append(f"- **Computed priority:** {priority} ({score:.2f}/100)")
        lines.append(f"- **Validation:** `{finding.validation_status}`")
        lines.append(f"- **Asset:** {_asset_label(finding)}")
        lines.append(f"- **CWE:** {finding.cwe or 'not specified'}")
        lines.append(f"- **CVE references:** {', '.join(finding.cve_refs or []) or 'none'}")
        cvss = f"{finding.cvss_score}" if finding.cvss_score is not None else "not provided"
        if finding.cvss_vector:
            cvss = f"{cvss} (`{finding.cvss_vector}`)"
        lines.append(f"- **CVSS:** {cvss}")
        lines.append(f"- **Evidence IDs:** {', '.join(finding.evidence_ids or []) or 'none'}")
        lines.append(f"- **Source:** {finding.source} ({finding.source_name or 'unknown'})")
        lines.append("")
        if finding.description:
            lines.extend([finding.description, ""])
        analysis = details.get("analysis")
        if isinstance(analysis, dict) and isinstance(analysis.get("interpretation"), str):
            lines.extend([f"**Interpretation:** {analysis['interpretation']}", ""])
        ai_analysis = details.get("ai_analysis")
        if isinstance(ai_analysis, dict) and isinstance(ai_analysis.get("summary"), str):
            fp_note = (
                " (flagged as likely false positive: "
                f"{ai_analysis.get('false_positive_reason') or 'no reason given'})"
                if ai_analysis.get("likely_false_positive")
                else ""
            )
            lines.extend([f"**AI analysis:** {ai_analysis['summary']}{fp_note}", ""])
        if risk is not None:
            lines.extend([f"**Risk rationale:** {risk.rationale}", ""])
            if risk.llm_rationale:
                lines.extend([f"**LLM risk explanation:** {risk.llm_rationale}", ""])
        lines.extend([f"**Remediation:** {_remediation_for(finding)}", ""])
    lines.extend(_evidence_lines(evidences))
    lines.extend(_flagged_lines(flagged))
    return "\n".join(lines).rstrip() + "\n"


def _build_executive(
    *,
    header: list[str],
    findings: list[Finding],
    priority_counts: Counter[str],
    flagged: list[Finding],
    assets: list[Any],
    services: list[Any],
) -> str:
    lines = [*header, "## Executive summary", ""]
    lines.append(
        f"This assessment covers {len(assets)} asset(s) and {len(services)} service(s), "
        f"with {len(findings)} recorded finding(s)."
    )
    lines.append("")
    posture_rows = [
        [priority, priority_counts.get(priority, 0)]
        for priority in ("critical", "high", "medium", "low", "info")
    ]
    lines.extend(_markdown_table(["Priority", "Findings"], posture_rows))
    lines.append("")

    top_findings = _sort_findings(findings)[:5]
    lines.extend(["## Top findings", ""])
    if top_findings:
        rows = []
        for finding in top_findings:
            priority, score = _priority_for_finding(finding)
            rows.append(
                [
                    finding.title,
                    finding.severity,
                    f"{priority} ({score:.2f})",
                    finding.validation_status,
                    _asset_label(finding),
                ]
            )
        lines.extend(
            _markdown_table(["Finding", "Severity", "Priority", "Validation", "Asset"], rows)
        )
    else:
        lines.append("No findings recorded.")
    lines.append("")
    lines.extend(_flagged_lines(flagged))

    lines.extend(["## Recommendations", ""])
    if top_findings:
        for finding in top_findings:
            lines.append(f"- **{finding.title}:** {_remediation_for(finding)}")
    else:
        lines.append("- Maintain current controls and continue periodic assessment.")
    lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _build_attack_surface(
    *,
    header: list[str],
    project: Any,
    assets: list[Any],
    services: list[Any],
    findings: list[Finding],
    evidence_count: int,
    recon_data: dict[str, Any] | None = None,
    research_data: dict[str, Any] | None = None,
    validation_data: dict[str, Any] | None = None,
    exploitation_data: dict[str, Any] | None = None,
) -> str:
    lines = [*header, *_authorization_lines(project), *_inventory_lines(assets, services)]
    if recon_data is not None:
        lines.extend(_recon_lines(recon_data))
    if research_data is not None:
        lines.extend(_research_lines(research_data))
    if validation_data is not None:
        lines.extend(_validation_lines(validation_data))
    if exploitation_data is not None:
        lines.extend(_exploitation_lines(exploitation_data))
    lines.extend(["## Findings by asset", ""])
    if findings:
        grouped: Counter[str] = Counter(
            finding.asset_identifier or "unspecified" for finding in findings
        )
        rows = [[asset, count] for asset, count in sorted(grouped.items())]
        lines.extend(_markdown_table(["Asset", "Finding count"], rows))
    else:
        lines.append("No findings recorded.")
    lines.append("")
    lines.extend(["## Information gaps", ""])
    gaps: list[str] = []
    for asset in assets:
        details = asset.details or {}
        missing = [label for label in ("criticality", "exposure") if not details.get(label)]
        if missing:
            gaps.append(f"- **{asset.identifier}:** missing {', '.join(missing)} information.")
    if gaps:
        lines.extend(gaps)
    else:
        lines.append("No asset information gaps identified.")
    lines.extend(["", f"Evidence artifacts recorded: {evidence_count}.", ""])
    return "\n".join(lines).rstrip() + "\n"


def _build_risk(
    *,
    header: list[str],
    findings: list[Finding],
    priority_counts: Counter[str],
) -> str:
    lines = [*header, "## Risk posture", ""]
    rows = [
        [priority, priority_counts.get(priority, 0)]
        for priority in ("critical", "high", "medium", "low", "info")
    ]
    lines.extend(_markdown_table(["Priority", "Findings"], rows))
    lines.extend(["", "## Risk assessments", ""])
    sorted_findings = _sort_findings(findings)
    if sorted_findings:
        table_rows = []
        for finding in sorted_findings:
            risk = finding.risk_assessment
            priority, score = _priority_for_finding(finding)
            if risk is not None:
                table_rows.append(
                    [
                        finding.title,
                        _asset_label(finding),
                        f"{risk.severity_score:.1f}",
                        f"{risk.exploitability_score:.1f}",
                        f"{risk.asset_criticality_score:.1f}",
                        f"{risk.business_impact_score:.1f}",
                        f"{risk.exposure_score:.1f}",
                        f"{risk.evidence_quality_score:.1f}",
                        f"{priority} ({score:.2f})",
                        finding.validation_status,
                    ]
                )
        lines.extend(
            _markdown_table(
                [
                    "Finding",
                    "Asset",
                    "Severity",
                    "Exploit.",
                    "Criticality",
                    "Impact",
                    "Exposure",
                    "Evidence",
                    "Priority",
                    "Validation",
                ],
                table_rows,
            )
        )
        lines.append("")
        for finding in sorted_findings:
            risk = finding.risk_assessment
            if risk is None:
                continue
            lines.extend([f"### {finding.title}", "", risk.rationale, ""])
            if risk.llm_rationale:
                lines.extend([f"LLM explanation: {risk.llm_rationale}", ""])
    else:
        lines.extend(["No findings recorded.", ""])
    return "\n".join(lines).rstrip() + "\n"


def _build_remediation(*, header: list[str], findings: list[Finding]) -> str:
    lines = [*header, "## Remediation plan", ""]
    if not findings:
        lines.extend(["No remediation items.", ""])
        return "\n".join(lines).rstrip() + "\n"
    sorted_findings = _sort_findings(findings)
    for priority in ("critical", "high", "medium", "low", "info"):
        group = [
            finding for finding in sorted_findings if _priority_for_finding(finding)[0] == priority
        ]
        if not group:
            continue
        lines.extend([f"## {priority.capitalize()} priority", ""])
        rows = [
            [
                finding.title,
                _asset_label(finding),
                finding.validation_status,
                _remediation_for(finding),
            ]
            for finding in group
        ]
        lines.extend(_markdown_table(["Finding", "Asset", "Validation", "Recommendation"], rows))
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def markdown_to_html(markdown: str) -> str:
    lines = markdown.splitlines()
    output: list[str] = []
    paragraph: list[str] = []
    list_items: list[str] = []
    table_rows: list[list[str]] = []

    def inline(text: str) -> str:
        escaped = html.escape(text)
        escaped = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", escaped)
        return re.sub(r"`(.+?)`", r"<code>\1</code>", escaped)

    def flush_paragraph() -> None:
        if paragraph:
            output.append(f"<p>{inline(' '.join(paragraph))}</p>")
            paragraph.clear()

    def flush_list() -> None:
        if list_items:
            output.append("<ul>" + "".join(list_items) + "</ul>")
            list_items.clear()

    def flush_table() -> None:
        nonlocal table_rows
        if not table_rows:
            return
        header = table_rows[0]
        body = table_rows[1:]
        cells = "".join(f"<th>{inline(cell)}</th>" for cell in header)
        body_html = "".join(
            "<tr>" + "".join(f"<td>{inline(cell)}</td>" for cell in row) + "</tr>" for row in body
        )
        output.append(f"<table><thead><tr>{cells}</tr></thead><tbody>{body_html}</tbody></table>")
        table_rows = []

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("|") and stripped.endswith("|"):
            flush_paragraph()
            flush_list()
            cells = [cell.strip() for cell in stripped.strip("|").split("|")]
            if all(re.fullmatch(r":?-{3,}:?", cell or "") for cell in cells):
                continue
            table_rows.append(cells)
            continue
        flush_table()
        if not stripped:
            flush_paragraph()
            flush_list()
            continue
        if stripped.startswith("# "):
            flush_paragraph()
            flush_list()
            output.append(f"<h1>{inline(stripped[2:])}</h1>")
        elif stripped.startswith("## "):
            flush_paragraph()
            flush_list()
            output.append(f"<h2>{inline(stripped[3:])}</h2>")
        elif stripped.startswith("### "):
            flush_paragraph()
            flush_list()
            output.append(f"<h3>{inline(stripped[4:])}</h3>")
        elif stripped.startswith("- "):
            flush_paragraph()
            list_items.append(f"<li>{inline(stripped[2:])}</li>")
        elif stripped.startswith("> "):
            flush_paragraph()
            flush_list()
            output.append(f"<blockquote>{inline(stripped[2:])}</blockquote>")
        else:
            flush_list()
            paragraph.append(stripped)
    flush_paragraph()
    flush_list()
    flush_table()
    return "\n".join(output)


def _report_snapshot(report: Report) -> dict[str, Any]:
    return {
        "id": report.id,
        "project_id": report.project_id,
        "report_type": report.report_type,
        "title": report.title,
        "status": report.status,
        "flagged_finding_ids": report.flagged_finding_ids,
        "approved_by": report.approved_by,
        "published_by": report.published_by,
    }


def _load_report(session: Session, report_id: str) -> Report:
    report = session.get(Report, report_id)
    if report is None:
        raise NotFoundError(f"Report '{report_id}' not found")
    return report


def get_report(session: Session, report_id: str) -> Report:
    return _load_report(session, report_id)


def list_reports(session: Session, *, project_id: str) -> list[Report]:
    stmt = select(Report).where(Report.project_id == project_id).order_by(Report.created_at.desc())
    return list(session.scalars(stmt))


def generate_report(
    session: Session,
    *,
    actor_id: str,
    project_id: str,
    report_type: str,
) -> Report:
    if report_type not in REPORT_TYPES:
        raise ValidationError(
            f"report_type must be one of {list(REPORT_TYPES)}",
            code="invalid_report_type",
        )
    project = project_service.get_project(session, project_id)
    assets = inventory_service.list_assets(session, project_id=project.id)
    services = inventory_service.list_services(session, project_id=project.id)
    findings = findings_service.list_findings(session, project_id=project.id)
    evidences = evidence_service.list_evidence(session, project_id=project.id)
    jobs = job_service.list_jobs(session, project_id=project.id)
    recon_endpoints = recon_service.list_endpoints(session, project_id=project.id)
    recon_coverage = recon_service.list_coverage(session, project_id=project.id)
    recon_leads = recon_service.list_leads(session, project_id=project.id)
    recon_gaps = recon_service.derive_recon_gaps(session, project)
    research_items = research_service.list_research_items(session, project_id=project.id)
    research_gaps = research_service.derive_research_gaps(session, project)
    validation_records = validation_service.list_validation_records(session, project_id=project.id)
    validation_gaps = validation_service.derive_validation_gaps(session, project)
    validation_data: dict[str, Any] = {
        "records": [
            {
                "id": record.id,
                "research_item_id": record.research_item_id,
                "research_title": next(
                    (item.title for item in research_items if item.id == record.research_item_id),
                    record.research_item_id,
                ),
                "verdict": record.verdict,
                "confidence": record.confidence,
                "validation_method": record.validation_method,
                "rationale": record.rationale,
                "evidence_ids": list(record.evidence_ids or []),
                "finding_ids": list(record.finding_ids or []),
            }
            for record in validation_records[:100]
        ],
        "by_verdict": dict(Counter(record.verdict for record in validation_records)),
        "gaps": validation_gaps,
    }
    exploitation_requests = exploitation_service.list_exploitation_requests(
        session, project_id=project.id
    )
    exploitation_data: dict[str, Any] = {
        "mode": project.exploitation_mode,
        "requests": [
            {
                "id": request.id,
                "title": request.title,
                "action": request.action,
                "target": request.target,
                "status": request.status,
                "outcome": request.outcome,
                "mode": request.mode,
                "evidence_ids": list(request.evidence_ids or []),
            }
            for request in exploitation_requests[:100]
        ],
        "by_status": dict(Counter(request.status for request in exploitation_requests)),
        "artifact_executions": [
            {
                "research_item_id": item.id,
                "title": item.title,
                "cve_refs": list(item.cve_refs or []),
                **execution,
            }
            for item in research_items
            if isinstance(item.details, dict)
            and isinstance(item.details.get("artifact_execution"), dict)
            for execution in [item.details["artifact_execution"]]
        ],
        "blocked_reasons": [
            {
                "research_item_id": item.id,
                "title": item.title,
                "cve_refs": list(item.cve_refs or []),
                "reason": (item.details or {}).get("exploitation_blocked_reason"),
            }
            for item in research_items
            if isinstance(item.details, dict) and item.details.get("exploitation_blocked_reason")
        ],
    }
    recon_data: dict[str, Any] = {
        "endpoints": [
            {
                "url": endpoint.url,
                "status_code": endpoint.status_code,
                "title": endpoint.title,
                "technology": endpoint.technology or [],
            }
            for endpoint in recon_endpoints[:100]
        ],
        "coverage": [
            {
                "method": item.method,
                "target": item.target,
                "port": item.port,
                "status": item.status,
                "result_count": item.result_count,
            }
            for item in recon_coverage[:100]
        ],
        "leads": [
            {
                "kind": lead.kind,
                "value": lead.value,
                "source": lead.source,
                "status": lead.status,
            }
            for lead in recon_leads[:100]
        ],
        "gaps": recon_gaps,
    }
    research_data: dict[str, Any] = {
        "items": [
            {
                "id": item.id,
                "research_type": item.research_type,
                "title": item.title,
                "summary": item.summary,
                "severity": item.severity,
                "cve_refs": list(item.cve_refs or []),
                "cwe_refs": list(item.cwe_refs or []),
                "confidence": item.confidence,
                "known_exploitation": item.known_exploitation,
                "validation_status": item.validation_status,
                "asset_identifier": item.asset_identifier,
                "details": item.details or {},
            }
            for item in research_items[:100]
        ],
        "gaps": research_gaps,
    }
    sorted_findings = _sort_findings(findings)
    flagged = _flagged_findings(findings)
    priority_counts: Counter[str] = Counter()
    severity_counts: Counter[str] = Counter()
    validation_counts: Counter[str] = Counter()
    for finding in findings:
        priority_counts[_priority_for_finding(finding)[0]] += 1
        severity_counts[finding.severity] += 1
        validation_counts[finding.validation_status] += 1

    generated_at = utcnow()
    title = f"{project.name} - {REPORT_LABELS[report_type]}"
    header = _header_lines(
        title=title,
        project=project,
        report_type=report_type,
        actor_id=actor_id,
        generated_at=generated_at,
        flagged=flagged,
    )
    if report_type == "technical":
        content = _build_technical(
            header=header,
            project=project,
            assets=assets,
            services=services,
            findings=findings,
            evidences=evidences,
            flagged=flagged,
            recon_data=recon_data,
            research_data=research_data,
            validation_data=validation_data,
            exploitation_data=exploitation_data,
        )
    elif report_type == "executive":
        content = _build_executive(
            header=header,
            findings=findings,
            priority_counts=priority_counts,
            flagged=flagged,
            assets=assets,
            services=services,
        )
    elif report_type == "attack_surface":
        content = _build_attack_surface(
            header=header,
            project=project,
            assets=assets,
            services=services,
            findings=findings,
            evidence_count=len(evidences),
            recon_data=recon_data,
            research_data=research_data,
            validation_data=validation_data,
            exploitation_data=exploitation_data,
        )
    elif report_type == "risk":
        content = _build_risk(
            header=header,
            findings=findings,
            priority_counts=priority_counts,
        )
    else:
        content = _build_remediation(header=header, findings=findings)

    structured_data: dict[str, Any] = {
        "report_type": report_type,
        "generated_at": generated_at.isoformat(),
        "project": {
            "id": project.id,
            "name": project.name,
            "client": project.client,
            "status": project.status,
        },
        "counts": {
            "assets": len(assets),
            "services": len(services),
            "findings": len(findings),
            "evidence": len(evidences),
            "jobs": len(jobs),
            "recon_endpoints": len(recon_endpoints),
            "recon_coverage": len(recon_coverage),
            "recon_leads": len(recon_leads),
        },
        "recon": {
            "coverage_by_method": recon_service.recon_snapshot(session, project)[
                "coverage_by_method"
            ],
            "gap_codes": [gap.get("code") for gap in recon_gaps],
            "coverage": recon_data["coverage"],
            "leads": recon_data["leads"],
            "endpoints": recon_data["endpoints"],
        },
        "priority_counts": dict(sorted(priority_counts.items())),
        "severity_counts": dict(sorted(severity_counts.items())),
        "validation_counts": dict(sorted(validation_counts.items())),
        "flagged_finding_ids": [finding.id for finding in flagged],
        "top_findings": [
            {
                "id": finding.id,
                "title": finding.title,
                "priority": _priority_for_finding(finding)[0],
                "score": _priority_for_finding(finding)[1],
                "validation_status": finding.validation_status,
            }
            for finding in sorted_findings[:5]
        ],
    }
    report = Report(
        project_id=project.id,
        report_type=report_type,
        title=title,
        status="draft",
        markdown_content=content,
        structured_data=structured_data,
        flagged_finding_ids=[finding.id for finding in flagged],
        generated_by=actor_id,
    )
    session.add(report)
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="report.generated",
        entity_type="report",
        entity_id=report.id,
        project_id=project.id,
        after=_report_snapshot(report),
        details={
            "report_type": report_type,
            "flagged_finding_ids": report.flagged_finding_ids,
        },
    )
    session.commit()
    return _load_report(session, report.id)


def approve_report(
    session: Session,
    *,
    actor_id: str,
    report_id: str,
    confirm: bool,
    note: str | None = None,
) -> Report:
    if not confirm:
        raise ConfirmationRequiredError("report approval")
    report = _load_report(session, report_id)
    if report.status != "draft":
        raise BroskiError(
            f"Only draft reports can be approved (current status: {report.status})",
            code="report_not_draft",
            status_code=409,
        )
    before = _report_snapshot(report)
    report.status = "approved"
    report.approved_by = actor_id
    report.approved_at = utcnow()
    report.approval_note = note
    report.updated_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="report.approved",
        entity_type="report",
        entity_id=report.id,
        project_id=report.project_id,
        before=before,
        after=_report_snapshot(report),
        details={"note": note},
    )
    session.commit()
    return _load_report(session, report.id)


def publish_report(
    session: Session,
    *,
    actor_id: str,
    report_id: str,
    confirm: bool,
    acknowledge_unverified: bool = False,
) -> Report:
    if not confirm:
        raise ConfirmationRequiredError("report publication")
    report = _load_report(session, report_id)
    if report.status != "approved":
        raise BroskiError(
            f"Only approved reports can be published (current status: {report.status})",
            code="report_not_approved",
            status_code=409,
        )
    findings = findings_service.list_findings(session, project_id=report.project_id)
    flagged = _flagged_findings(findings)
    flagged_ids = [finding.id for finding in flagged]
    if flagged_ids and not acknowledge_unverified:
        raise BroskiError(
            "Report contains unverified or needs-review findings; set "
            "acknowledge_unverified=true to publish anyway",
            code="unverified_findings_acknowledgement_required",
            status_code=409,
            details={"flagged_finding_ids": flagged_ids},
        )
    before = _report_snapshot(report)
    report.flagged_finding_ids = flagged_ids
    report.status = "published"
    report.published_by = actor_id
    report.published_at = utcnow()
    report.updated_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="report.published",
        entity_type="report",
        entity_id=report.id,
        project_id=report.project_id,
        before=before,
        after=_report_snapshot(report),
        details={"flagged_finding_ids": flagged_ids},
    )
    session.commit()
    return _load_report(session, report.id)
