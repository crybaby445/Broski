"""Risk Analysis agent: deterministic scoring plus LLM explanation."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from sqlalchemy import select

from broski.agents.base import AgentContext, AgentExecution, BaseAgent, call_llm
from broski.agents.json_utils import extract_json
from broski.agents.prompts import RISK_ANALYST_SYSTEM_PROMPT
from broski.agents.skills import build_system_prompt
from broski.db.models import Evidence, Finding, RiskAssessment, utcnow
from broski.domain import findings as findings_service
from broski.domain.risk import compute_risk


def _as_text(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


class RiskAnalystAgent(BaseAgent):
    agent_name = "risk_analyst"
    default_skill_id = "risk-analysis"

    def input_summary(self, context: AgentContext) -> dict[str, Any]:
        findings = findings_service.list_findings(
            context.session, project_id=context.project.id
        )
        return {"project_id": context.project.id, "finding_count": len(findings)}

    def execute(self, context: AgentContext) -> AgentExecution:
        findings = findings_service.list_findings(
            context.session, project_id=context.project.id
        )
        existing_evidence_ids = set(
            context.session.scalars(
                select(Evidence.id).where(Evidence.project_id == context.project.id)
            )
        )
        priorities: Counter[str] = Counter()
        llm_payload: list[dict[str, Any]] = []

        for finding in findings:
            details = dict(finding.details or {})
            asset_details = finding.asset.details if finding.asset is not None else {}
            if not isinstance(asset_details, dict):
                asset_details = {}
            evidence_count = len(
                [
                    evidence_id
                    for evidence_id in (finding.evidence_ids or [])
                    if evidence_id in existing_evidence_ids
                ]
            )
            computation = compute_risk(
                severity=finding.severity,
                cvss_score=finding.cvss_score,
                cve_refs=list(finding.cve_refs or []),
                cwe=finding.cwe,
                asset_criticality=_as_text(asset_details.get("criticality"))
                or _as_text(details.get("asset_criticality")),
                exposure=_as_text(asset_details.get("exposure"))
                or _as_text(details.get("exposure")),
                business_impact=_as_text(details.get("business_impact")),
                evidence_quality=_as_text(details.get("evidence_quality")),
                evidence_count=evidence_count,
            )
            risk = finding.risk_assessment
            if risk is None:
                risk = RiskAssessment(
                    finding_id=finding.id,
                    project_id=context.project.id,
                    severity_score=computation.severity_score,
                    exploitability_score=computation.exploitability_score,
                    asset_criticality_score=computation.asset_criticality_score,
                    business_impact_score=computation.business_impact_score,
                    exposure_score=computation.exposure_score,
                    evidence_quality_score=computation.evidence_quality_score,
                    computed_score=computation.computed_score,
                    computed_priority=computation.computed_priority,
                    rationale=computation.rationale,
                )
                finding.risk_assessment = risk
                context.session.add(risk)
            else:
                risk.severity_score = computation.severity_score
                risk.exploitability_score = computation.exploitability_score
                risk.asset_criticality_score = computation.asset_criticality_score
                risk.business_impact_score = computation.business_impact_score
                risk.exposure_score = computation.exposure_score
                risk.evidence_quality_score = computation.evidence_quality_score
                risk.computed_score = computation.computed_score
                risk.computed_priority = computation.computed_priority
                risk.rationale = computation.rationale
                risk.llm_rationale = None
                risk.llm_provider = None
                risk.llm_model = None
                risk.updated_at = utcnow()
            priorities[computation.computed_priority] += 1
            llm_payload.append(
                {
                    "id": finding.id,
                    "title": finding.title,
                    "severity": finding.severity,
                    "cwe": finding.cwe,
                    "cve_refs": list(finding.cve_refs or []),
                    "cvss_score": finding.cvss_score,
                    "computed_score": computation.computed_score,
                    "computed_priority": computation.computed_priority,
                    "components": {
                        "severity": computation.severity_score,
                        "exploitability": computation.exploitability_score,
                        "asset_criticality": computation.asset_criticality_score,
                        "business_impact": computation.business_impact_score,
                        "exposure": computation.exposure_score,
                        "evidence_quality": computation.evidence_quality_score,
                    },
                }
            )
        context.session.flush()

        response, llm_error = call_llm(
            context,
            system=build_system_prompt(RISK_ANALYST_SYSTEM_PROMPT, context.skill),
            user=json.dumps({"findings": llm_payload}, sort_keys=True, default=str),
        )
        enriched = 0
        if response is not None:
            parsed = extract_json(response.text)
            llm_findings = parsed.get("findings") if isinstance(parsed, dict) else None
            if isinstance(llm_findings, list):
                findings_by_id: dict[str, Finding] = {
                    finding.id: finding for finding in findings
                }
                for item in llm_findings:
                    if not isinstance(item, dict):
                        continue
                    finding_id = item.get("id")
                    rationale = item.get("rationale")
                    if (
                        not isinstance(finding_id, str)
                        or finding_id not in findings_by_id
                        or not isinstance(rationale, str)
                    ):
                        continue
                    risk = findings_by_id[finding_id].risk_assessment
                    if risk is None:
                        continue
                    risk.llm_rationale = rationale
                    risk.llm_provider = response.provider
                    risk.llm_model = response.model
                    risk.updated_at = utcnow()
                    enriched += 1
                context.session.flush()
            else:
                llm_error = "LLM response was not valid structured JSON"

        output = {
            "findings_analyzed": len(findings),
            "risk_assessments": len(findings),
            "priority_counts": dict(sorted(priorities.items())),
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
