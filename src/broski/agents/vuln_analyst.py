"""Vulnerability Intelligence agent: CVE/CWE/CVSS interpretation and AI enrichment."""

from __future__ import annotations

import json
from typing import Any

from broski.agents.base import AgentContext, AgentExecution, BaseAgent, call_llm
from broski.agents.json_utils import extract_json
from broski.agents.prompts import VULN_ANALYST_SYSTEM_PROMPT
from broski.agents.skills import build_system_prompt
from broski.db.models import utcnow
from broski.domain import findings as findings_service

CWE_TITLES: dict[str, str] = {
    "CWE-22": "Path Traversal",
    "CWE-78": "OS Command Injection",
    "CWE-79": "Cross-site Scripting (XSS)",
    "CWE-89": "SQL Injection",
    "CWE-119": "Buffer Overflow",
    "CWE-287": "Improper Authentication",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-434": "Unrestricted Upload of File with Dangerous Type",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
}


def _cvss_band(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


class VulnAnalystAgent(BaseAgent):
    agent_name = "vuln_analyst"
    default_skill_id = "vuln-triage"

    def input_summary(self, context: AgentContext) -> dict[str, Any]:
        findings = findings_service.list_findings(
            context.session, project_id=context.project.id
        )
        return {"project_id": context.project.id, "finding_count": len(findings)}

    def execute(self, context: AgentContext) -> AgentExecution:
        findings = findings_service.list_findings(
            context.session, project_id=context.project.id
        )
        llm_payload: list[dict[str, Any]] = []
        for finding in findings:
            details = dict(finding.details or {})
            cwe_title = CWE_TITLES.get(finding.cwe or "", "Unclassified CWE")
            if finding.cvss_score is not None:
                cvss_band = _cvss_band(finding.cvss_score)
                cvss_text = f"CVSS {finding.cvss_score:.1f} ({cvss_band})"
            else:
                cvss_band = None
                cvss_text = "no CVSS score provided"
            interpretation = (
                f"Severity '{finding.severity}'; CWE {finding.cwe or 'not specified'} "
                f"({cwe_title}); CVEs: {', '.join(finding.cve_refs or []) or 'none'}; "
                f"{cvss_text}."
            )
            details["analysis"] = {
                "cwe": finding.cwe,
                "cwe_title": cwe_title,
                "cve_refs": list(finding.cve_refs or []),
                "cvss_score": finding.cvss_score,
                "cvss_severity": cvss_band,
                "cvss_vector": finding.cvss_vector,
                "reported_severity": finding.severity,
                "interpretation": interpretation,
            }
            finding.details = details
            finding.updated_at = utcnow()
            llm_payload.append(
                {
                    "id": finding.id,
                    "title": finding.title,
                    "description": finding.description[:1000],
                    "severity": finding.severity,
                    "cwe": finding.cwe,
                    "cve_refs": list(finding.cve_refs or []),
                    "cvss_score": finding.cvss_score,
                    "evidence_count": len(finding.evidence_ids or []),
                }
            )
        context.session.flush()

        response, llm_error = call_llm(
            context,
            system=build_system_prompt(VULN_ANALYST_SYSTEM_PROMPT, context.skill),
            user=json.dumps({"findings": llm_payload}, sort_keys=True, default=str),
        )
        enriched = 0
        if response is not None:
            parsed = extract_json(response.text)
            llm_findings = parsed.get("findings") if isinstance(parsed, dict) else None
            if isinstance(llm_findings, list):
                by_id = {finding.id: finding for finding in findings}
                for item in llm_findings:
                    if not isinstance(item, dict):
                        continue
                    finding_id = item.get("id")
                    if not isinstance(finding_id, str) or finding_id not in by_id:
                        continue
                    finding = by_id[finding_id]
                    summary = item.get("summary")
                    likely_fp = item.get("likely_false_positive")
                    fp_reason = item.get("false_positive_reason")
                    details = dict(finding.details or {})
                    details["ai_analysis"] = {
                        "summary": summary if isinstance(summary, str) else "",
                        "likely_false_positive": likely_fp
                        if isinstance(likely_fp, bool)
                        else False,
                        "false_positive_reason": fp_reason
                        if isinstance(fp_reason, str)
                        else None,
                        "provider": response.provider,
                        "model": response.model,
                    }
                    finding.details = details
                    enriched += 1
                context.session.flush()
            else:
                llm_error = "LLM response was not valid structured JSON"

        output = {
            "findings_analyzed": len(findings),
            "cves_interpreted": sum(1 for finding in findings if finding.cve_refs),
            "cwes_classified": sum(1 for finding in findings if finding.cwe),
            "llm_enriched": enriched,
            "llm_error": llm_error,
        }
        status = "succeeded" if llm_error is None else "partial"
        if response is not None:
            return AgentExecution(
                output_summary=output,
                status=status,
                provider=response.provider,
                model=response.model,
                usage=response.usage,
                error=llm_error,
            )
        return AgentExecution(output_summary=output, status=status, error=llm_error)
