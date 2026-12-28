"""Research intelligence agents and suite over recon results."""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import BaseModel, Field

from broski.agents.base import (
    AgentContext,
    AgentExecution,
    AgentOutcome,
    BaseAgent,
    call_llm,
)
from broski.agents.json_utils import extract_json
from broski.agents.prompts import RESEARCH_SPECIALIST_SYSTEM_PROMPT
from broski.agents.providers.base import LLMProvider
from broski.agents.providers.budget import BudgetedProvider
from broski.agents.skills import build_system_prompt
from broski.core.config import Settings
from broski.db.models import ResearchItem, utcnow
from broski.domain import projects as project_service
from broski.domain import recon as recon_service
from broski.domain import research as research_service
from broski.domain.research_knowledge import (
    ResearchCandidate,
    match_exposure_patterns,
    match_vulnerability_knowledge,
)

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


def _string_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


def _normalize_references(value: Any) -> list[dict[str, str]]:
    if not isinstance(value, list):
        return []
    references: list[dict[str, str]] = []
    for item in value:
        if isinstance(item, str) and item.strip():
            references.append({"title": item.strip(), "url": ""})
        elif isinstance(item, dict):
            title = str(item.get("title") or item.get("name") or "").strip()
            url = str(item.get("url") or item.get("link") or "").strip()
            if title or url:
                references.append({"title": title or url, "url": url})
    return references


def _lp_candidates(parsed: Any, default_type: str) -> list[dict[str, Any]]:
    if isinstance(parsed, dict):
        raw = parsed.get("items") or parsed.get("research_items") or []
    elif isinstance(parsed, list):
        raw = parsed
    else:
        raw = []
    if not isinstance(raw, list):
        return []
    candidates: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "").strip()[:500]
        if not title:
            continue
        raw_type = str(item.get("research_type") or default_type).strip().lower()
        research_type = (
            raw_type if raw_type in research_service.RESEARCH_TYPES else default_type
        )
        cves = sorted(
            {
                cve.upper()
                for cve in _string_list(item.get("cve_refs"))
                if _CVE_RE.fullmatch(cve)
            }
        )
        cwes = sorted(
            {
                cwe.upper()
                for cwe in _string_list(item.get("cwe_refs"))
                if _CWE_RE.fullmatch(cwe)
            }
        )
        raw_severity = str(item.get("severity") or "").strip().lower()
        severity = raw_severity if raw_severity in _ALLOWED_SEVERITIES else None
        raw_exploitation = str(item.get("known_exploitation") or "unknown").strip().lower()
        known_exploitation = (
            raw_exploitation
            if raw_exploitation in _ALLOWED_EXPLOITATION
            else "unknown"
        )
        raw_cvss = item.get("cvss_score")
        cvss_score: float | None = None
        if (
            isinstance(raw_cvss, int | float)
            and not isinstance(raw_cvss, bool)
            and 0.0 <= float(raw_cvss) <= 10.0
        ):
            cvss_score = round(float(raw_cvss), 2)
        summary = str(
            item.get("summary") or item.get("rationale") or item.get("description") or ""
        ).strip()[:4000]
        candidates.append(
            {
                "research_type": research_type,
                "title": title,
                "summary": summary,
                "cve_refs": cves,
                "cwe_refs": cwes,
                "severity": severity,
                "cvss_score": cvss_score,
                "confidence": "low",
                "known_exploitation": known_exploitation,
                "validation_status": "needs_review",
                "references": _normalize_references(item.get("references")),
                "evidence_ids": [],
                "finding_ids": [],
                "details": {
                    "llm_generated": True,
                    "llm_confidence": item.get("confidence"),
                    "rationale": str(item.get("rationale") or "").strip(),
                    "validation_steps": _string_list(item.get("validation_steps")),
                    "exploitation_context": str(
                        item.get("exploitation_context") or ""
                    ).strip(),
                },
            }
        )
    return candidates


def _compact_dossier(dossier: dict[str, Any]) -> dict[str, Any]:
    return {
        "project_id": dossier.get("project_id"),
        "name": dossier.get("name"),
        "asset_count": dossier.get("asset_count"),
        "service_count": dossier.get("service_count"),
        "endpoint_count": dossier.get("endpoint_count"),
        "finding_count": dossier.get("finding_count"),
        "evidence_count": dossier.get("evidence_count"),
        "coverage_count": dossier.get("coverage_count"),
        "lead_count": dossier.get("lead_count"),
        "assets": dossier.get("assets", [])[:20],
        "services": dossier.get("services", [])[:50],
        "endpoints": [
            {
                **item,
                "details_preview": str(item.get("details_preview") or "")[:500],
            }
            for item in dossier.get("endpoints", [])[:50]
        ],
        "findings": [
            {
                **item,
                "description": str(item.get("description") or "")[:600],
                "details_preview": str(item.get("details_preview") or "")[:500],
            }
            for item in dossier.get("findings", [])[:50]
        ],
        "evidence": [
            {
                **item,
                "details_preview": str(item.get("details_preview") or "")[:800],
            }
            for item in dossier.get("evidence", [])[:25]
        ],
        "coverage": dossier.get("coverage", [])[:50],
        "leads": dossier.get("leads", [])[:50],
        "research_items": [
            {
                key: value
                for key, value in item.items()
                if key not in {"details", "references"}
            }
            | {"summary": str(item.get("summary") or "")[:500]}
            for item in dossier.get("research_items", [])[:50]
        ],
        "fingerprint_texts": [
            str(text)[:1200] for text in dossier.get("fingerprint_texts", [])[:20]
        ],
    }


class _ResearchAnalysisAgent(BaseAgent):
    default_skill_id: str | None = None
    default_research_type: str = "vulnerability"
    allow_llm_items: bool = True

    def _candidates(
        self, context: AgentContext, dossier: dict[str, Any]
    ) -> list[ResearchCandidate]:
        return []

    def _deterministic(
        self,
        context: AgentContext,
        dossier: dict[str, Any],
        items: list[ResearchItem],
    ) -> dict[str, Any]:
        return {}

    def input_summary(self, context: AgentContext) -> dict[str, Any]:
        snapshot = research_service.research_snapshot(context.session, context.project)
        return {
            "project_id": context.project.id,
            "research_item_count": snapshot["item_count"],
            "asset_count": len(
                recon_service.recon_snapshot(context.session, context.project).get(
                    "assets", []
                )
            ),
        }

    def _persist_candidates(
        self,
        context: AgentContext,
        candidates: list[dict[str, Any]],
        *,
        source: str,
    ) -> list[ResearchItem]:
        persisted: list[ResearchItem] = []
        for candidate in candidates:
            persisted.append(
                research_service.upsert_research_item(
                    context.session,
                    actor_id=context.actor_id,
                    project_id=context.project.id,
                    source=source,
                    **candidate,
                )
            )
        context.session.flush()
        return persisted

    def execute(self, context: AgentContext) -> AgentExecution:
        dossier = research_service.research_dossier(context.session, context.project)
        candidates = self._candidates(context, dossier)
        persisted = self._persist_candidates(
            context,
            [candidate.item_kwargs() for candidate in candidates],
            source=self.agent_name,
        )
        deterministic = self._deterministic(context, dossier, persisted)
        if not self.allow_llm_items:
            return AgentExecution(
                output_summary={
                    **deterministic,
                    "llm_narrative": None,
                    "llm_items_persisted": 0,
                    "llm_error": None,
                },
                status="succeeded",
            )
        response, llm_error = call_llm(
            context,
            system=build_system_prompt(RESEARCH_SPECIALIST_SYSTEM_PROMPT, context.skill),
            user=json.dumps(
                {
                    "agent": self.agent_name,
                    "research_type": self.default_research_type,
                    "dossier": _compact_dossier(dossier),
                    "deterministic_items": [
                        {
                            "id": item.id,
                            "title": item.title,
                            "research_type": item.research_type,
                            "cve_refs": item.cve_refs,
                            "cwe_refs": item.cwe_refs,
                            "severity": item.severity,
                            "confidence": item.confidence,
                            "known_exploitation": item.known_exploitation,
                        }
                        for item in persisted
                    ],
                },
                sort_keys=True,
                default=str,
            ),
        )
        llm_narrative: str | None = None
        llm_items_persisted = 0
        if response is not None:
            parsed = extract_json(response.text)
            if isinstance(parsed, dict):
                narrative = parsed.get("narrative") or parsed.get("summary")
                if isinstance(narrative, str) and narrative.strip():
                    llm_narrative = narrative.strip()
                if self.allow_llm_items:
                    llm_payload = _lp_candidates(parsed, self.default_research_type)
                    llm_items = self._persist_candidates(
                        context, llm_payload, source=f"llm:{self.agent_name}"
                    )
                    llm_items_persisted = len(llm_items)
            elif isinstance(parsed, list):
                if self.allow_llm_items:
                    llm_payload = _lp_candidates(parsed, self.default_research_type)
                    llm_items = self._persist_candidates(
                        context, llm_payload, source=f"llm:{self.agent_name}"
                    )
                    llm_items_persisted = len(llm_items)
            else:
                llm_narrative = response.text
        output = {
            **deterministic,
            "llm_narrative": llm_narrative,
            "llm_items_persisted": llm_items_persisted,
            "llm_error": llm_error,
        }
        if response is not None:
            return AgentExecution(
                output_summary=output,
                status="succeeded",
                provider=response.provider,
                model=response.model,
                usage=response.usage,
            )
        return AgentExecution(
            output_summary=output, status="partial", error=llm_error
        )


class ResearchIntakeAgent(_ResearchAnalysisAgent):
    agent_name = "research_intake"
    default_skill_id = "research-intake"
    default_research_type = "correlation"
    allow_llm_items = False

    def _deterministic(
        self,
        context: AgentContext,
        dossier: dict[str, Any],
        items: list[ResearchItem],
    ) -> dict[str, Any]:
        return {
            "agent": self.agent_name,
            "asset_count": dossier["asset_count"],
            "service_count": dossier["service_count"],
            "endpoint_count": dossier["endpoint_count"],
            "finding_count": dossier["finding_count"],
            "evidence_count": dossier["evidence_count"],
            "fingerprint_hints": list(dossier.get("fingerprint_texts", []))[:20],
            "research_ready": bool(
                dossier["asset_count"]
                or dossier["service_count"]
                or dossier["endpoint_count"]
                or dossier["finding_count"]
                or dossier["evidence_count"]
            ),
            "gaps": research_service.derive_research_gaps(
                context.session, context.project
            ),
        }


class ResearchVulnAgent(_ResearchAnalysisAgent):
    agent_name = "research_vuln"
    default_skill_id = "research-vulnerability"
    default_research_type = "vulnerability"

    def _candidates(
        self, context: AgentContext, dossier: dict[str, Any]
    ) -> list[ResearchCandidate]:
        return match_vulnerability_knowledge(dossier)

    def _deterministic(
        self,
        context: AgentContext,
        dossier: dict[str, Any],
        items: list[ResearchItem],
    ) -> dict[str, Any]:
        cves = sorted({cve for item in items for cve in (item.cve_refs or [])})
        return {
            "agent": self.agent_name,
            "items_persisted": [item.id for item in items],
            "item_count": len(items),
            "cves": cves,
            "cve_count": len(cves),
            "findings_considered": dossier["finding_count"],
            "services_analyzed": dossier["service_count"],
            "fingerprint_hint_count": len(dossier.get("fingerprint_texts", [])),
        }


class ResearchExposureAgent(_ResearchAnalysisAgent):
    agent_name = "research_exposure"
    default_skill_id = "research-exposure"
    default_research_type = "exposure"

    def _candidates(
        self, context: AgentContext, dossier: dict[str, Any]
    ) -> list[ResearchCandidate]:
        return match_exposure_patterns(dossier)

    def _deterministic(
        self,
        context: AgentContext,
        dossier: dict[str, Any],
        items: list[ResearchItem],
    ) -> dict[str, Any]:
        return {
            "agent": self.agent_name,
            "items_persisted": [item.id for item in items],
            "item_count": len(items),
            "exposure_titles": [item.title for item in items],
            "asset_identifier": items[0].asset_identifier if items else None,
        }


class ResearchExploitAgent(_ResearchAnalysisAgent):
    agent_name = "research_exploit"
    default_skill_id = "research-exploitation"
    default_research_type = "exploitation"

    def _candidates(
        self, context: AgentContext, dossier: dict[str, Any]
    ) -> list[ResearchCandidate]:
        candidates: list[ResearchCandidate] = []
        exploitation_statuses = {"public_poc", "known_in_the_wild", "known_target"}
        seen_keys: set[str] = set()
        for raw_item in dossier.get("research_items", []):
            if not isinstance(raw_item, dict):
                continue
            if raw_item.get("research_type") == "exploitation":
                continue
            status = str(raw_item.get("known_exploitation") or "unknown")
            cve_refs = [
                str(cve) for cve in raw_item.get("cve_refs", []) if isinstance(cve, str)
            ]
            if status not in exploitation_statuses and not cve_refs:
                continue
            key_source = (
                "|".join(sorted(cve_refs))
                or str((raw_item.get("details") or {}).get("knowledge_key") or raw_item.get("id"))
            )
            knowledge_key = f"exploitation:{key_source}"
            if knowledge_key in seen_keys:
                continue
            seen_keys.add(knowledge_key)
            details = dict(raw_item.get("details") or {})
            context_text = str(
                details.get("exploitation_context")
                or "No public exploitation context has been confirmed; validate "
                "exposure conditions."
            )
            candidates.append(
                ResearchCandidate(
                    knowledge_key=knowledge_key,
                    research_type="exploitation",
                    title=f"Exploitation context: {raw_item.get('title')}",
                    summary=context_text,
                    cve_refs=cve_refs,
                    cwe_refs=[
                        str(cwe)
                        for cwe in raw_item.get("cwe_refs", [])
                        if isinstance(cwe, str)
                    ],
                    severity=raw_item.get("severity")
                    if isinstance(raw_item.get("severity"), str)
                    else None,
                    cvss_score=raw_item.get("cvss_score")
                    if isinstance(raw_item.get("cvss_score"), int | float)
                    else None,
                    confidence="medium",
                    known_exploitation=status,
                    references=[
                        ref
                        for ref in raw_item.get("references", [])
                        if isinstance(ref, dict)
                    ],
                    validation_steps=[
                        "Validate exploitation preconditions with explicit operator approval.",
                        "Do not use credential attacks, persistence, or destructive payloads.",
                    ],
                    exploitation_context=context_text,
                    asset_id=raw_item.get("asset_id")
                    if isinstance(raw_item.get("asset_id"), str)
                    else None,
                    asset_identifier=raw_item.get("asset_identifier")
                    if isinstance(raw_item.get("asset_identifier"), str)
                    else None,
                    port=raw_item.get("port")
                    if isinstance(raw_item.get("port"), int)
                    else None,
                    protocol=raw_item.get("protocol")
                    if isinstance(raw_item.get("protocol"), str)
                    else None,
                    service=raw_item.get("service")
                    if isinstance(raw_item.get("service"), str)
                    else None,
                    product=raw_item.get("product")
                    if isinstance(raw_item.get("product"), str)
                    else None,
                    version=raw_item.get("version")
                    if isinstance(raw_item.get("version"), str)
                    else None,
                    evidence_ids=[
                        evidence_id
                        for evidence_id in raw_item.get("evidence_ids", [])
                        if isinstance(evidence_id, str)
                    ],
                    finding_ids=[
                        finding_id
                        for finding_id in raw_item.get("finding_ids", [])
                        if isinstance(finding_id, str)
                    ],
                    details={
                        "related_research_item_id": raw_item.get("id"),
                        "source_research_type": raw_item.get("research_type"),
                    },
                )
            )
        return candidates

    def _deterministic(
        self,
        context: AgentContext,
        dossier: dict[str, Any],
        items: list[ResearchItem],
    ) -> dict[str, Any]:
        return {
            "agent": self.agent_name,
            "items_persisted": [item.id for item in items],
            "item_count": len(items),
            "exploited_cves": sorted(
                {cve for item in items for cve in (item.cve_refs or [])}
            ),
            "known_exploitation": sorted(
                {item.known_exploitation for item in items if item.known_exploitation}
            ),
        }


class ResearchCorrelateAgent(_ResearchAnalysisAgent):
    agent_name = "research_correlate"
    default_skill_id = "research-correlation"
    default_research_type = "correlation"
    allow_llm_items = False

    def _deterministic(
        self,
        context: AgentContext,
        dossier: dict[str, Any],
        items: list[ResearchItem],
    ) -> dict[str, Any]:
        all_items = research_service.list_research_items(
            context.session, project_id=context.project.id
        )
        linked_evidence = sum(len(item.evidence_ids or []) for item in all_items)
        linked_findings = sum(len(item.finding_ids or []) for item in all_items)
        return {
            "agent": self.agent_name,
            "item_count": len(all_items),
            "linked_evidence_references": linked_evidence,
            "linked_finding_references": linked_findings,
            "assets_with_research": sorted(
                {item.asset_identifier for item in all_items if item.asset_identifier}
            ),
            "gaps": research_service.derive_research_gaps(
                context.session, context.project
            ),
        }


class ResearchQAAgent(_ResearchAnalysisAgent):
    agent_name = "research_validate"
    default_skill_id = "research-evidence-qa"
    default_research_type = "validation"
    allow_llm_items = False

    def _deterministic(
        self,
        context: AgentContext,
        dossier: dict[str, Any],
        items: list[ResearchItem],
    ) -> dict[str, Any]:
        all_items = research_service.list_research_items(
            context.session, project_id=context.project.id
        )
        issues: list[dict[str, Any]] = []
        supported = 0
        needs_review = 0
        for item in all_items:
            item_issues: list[str] = []
            if not (item.evidence_ids or []):
                item_issues.append("missing_evidence")
            if not (item.references or []):
                item_issues.append("missing_references")
            if item.cve_refs and any(not _CVE_RE.fullmatch(cve) for cve in item.cve_refs):
                item_issues.append("invalid_cve_reference")
            if (item.source or "").startswith("llm:"):
                item_issues.append("llm_generated_needs_human_validation")
            if item_issues:
                needs_review += 1
                item.validation_status = (
                    "supported"
                    if item.validation_status == "supported"
                    and not any(
                        issue == "llm_generated_needs_human_validation"
                        for issue in item_issues
                    )
                    else "needs_review"
                )
                issues.append(
                    {
                        "research_item_id": item.id,
                        "title": item.title,
                        "issues": item_issues,
                    }
                )
            else:
                supported += 1
                item.validation_status = "supported"
            details = dict(item.details or {})
            details["qa"] = {
                "checked_at": utcnow().isoformat(),
                "issues": item_issues,
                "evidence_linked": bool(item.evidence_ids),
                "references_count": len(item.references or []),
            }
            item.details = details
            item.last_seen = utcnow()
            context.session.flush()
        return {
            "agent": self.agent_name,
            "items_checked": len(all_items),
            "supported_count": supported,
            "needs_review_count": needs_review,
            "issue_count": len(issues),
            "issues": issues,
        }


RESEARCH_SUITE_AGENTS: tuple[type[_ResearchAnalysisAgent], ...] = (
    ResearchIntakeAgent,
    ResearchVulnAgent,
    ResearchExposureAgent,
    ResearchExploitAgent,
    ResearchCorrelateAgent,
    ResearchQAAgent,
)


class ResearchSuiteSummary(BaseModel):
    project_id: str
    status: str
    agents: list[str] = Field(default_factory=list)
    agent_run_ids: list[str] = Field(default_factory=list)
    llm_used: bool = False
    llm_calls: int = 0
    llm_total_tokens: int = 0
    llm_errors: list[str] = Field(default_factory=list)
    outputs: list[dict[str, Any]] = Field(default_factory=list)
    item_count: int = 0
    item_ids: list[str] = Field(default_factory=list)
    cve_count: int = 0


def run_research_analysis_suite(
    session: Any,
    *,
    settings: Settings,
    project_id: str,
    actor_id: str,
    provider: LLMProvider | None = None,
) -> ResearchSuiteSummary:
    project = project_service.get_project(session, project_id)
    budgeted = (
        BudgetedProvider(
            provider,
            max_calls=settings.llm.max_calls_per_analysis,
            max_total_tokens=settings.llm.max_total_tokens_per_analysis,
        )
        if provider is not None
        else None
    )
    context = AgentContext(
        session=session,
        settings=settings,
        project=project,
        actor_id=actor_id,
        provider=budgeted,
    )
    outcomes: list[AgentOutcome] = []
    for agent_cls in RESEARCH_SUITE_AGENTS:
        outcomes.append(agent_cls().run(context))
    statuses = [outcome.status for outcome in outcomes]
    if all(status == "succeeded" for status in statuses):
        status = "succeeded"
    elif any(status in ("succeeded", "partial") for status in statuses):
        status = "partial"
    else:
        status = "failed"
    llm_errors = [
        f"{outcome.agent_name}: {outcome.output_summary.get('llm_error')}"
        for outcome in outcomes
        if outcome.output_summary.get("llm_error")
    ]
    snapshot = research_service.research_snapshot(session, project)
    return ResearchSuiteSummary(
        project_id=project_id,
        status=status,
        agents=[outcome.agent_name for outcome in outcomes],
        agent_run_ids=[outcome.run_id for outcome in outcomes],
        llm_used=any(outcome.provider is not None for outcome in outcomes),
        llm_calls=budgeted.calls if budgeted is not None else 0,
        llm_total_tokens=budgeted.total_tokens if budgeted is not None else 0,
        llm_errors=llm_errors,
        outputs=[outcome.output_summary for outcome in outcomes],
        item_count=snapshot["item_count"],
        item_ids=[item.id for item in research_service.list_research_items(
            session, project_id=project_id
        )],
        cve_count=snapshot["cve_count"],
    )
