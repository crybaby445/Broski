"""LLM-grounded research intelligence agents with strict verification.

Research hypotheses are proposed only by LLM agents over a normalized recon
context plus authoritative intel records. Deterministic code in this module is
limited to context assembly, verification, correlation, QA, and safety checks;
there is no deterministic hypothesis fallback.
"""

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
    llm_failure_code,
)
from broski.agents.intel_specialists import VulnerabilityIntelAgent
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
from broski.domain.intel import (
    IntelProvider,
    IntelQueryResult,
    LocalIntelProvider,
    build_intel_provider,
)
from broski.domain.research_context import ResearchContext, build_research_context
from broski.domain.research_verification import verify_research_candidates

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
LLM_RESEARCH_AGENTS = frozenset(
    {"research_vuln", "research_exposure", "research_exploit"}
)


def _string_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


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
        "fingerprint_texts": [
            str(text)[:1200] for text in dossier.get("fingerprint_texts", [])[:20]
        ],
    }


def _existing_items_for_prompt(dossier: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for item in dossier.get("research_items", [])[:50]:
        if not isinstance(item, dict):
            continue
        items.append(
            {
                "id": item.get("id"),
                "research_type": item.get("research_type"),
                "title": item.get("title"),
                "summary": str(item.get("summary") or "")[:500],
                "cve_refs": item.get("cve_refs", []),
                "cwe_refs": item.get("cwe_refs", []),
                "severity": item.get("severity"),
                "confidence": item.get("confidence"),
                "known_exploitation": item.get("known_exploitation"),
                "asset_identifier": item.get("asset_identifier"),
                "port": item.get("port"),
                "product": item.get("product"),
                "version": item.get("version"),
                "evidence_ids": item.get("evidence_ids", []),
                "finding_ids": item.get("finding_ids", []),
                "details": {
                    key: value
                    for key, value in (item.get("details") or {}).items()
                    if key in {"intel_id", "knowledge_key", "validation_steps"}
                },
            }
        )
    return items


class _ResearchAnalysisAgent(BaseAgent):
    default_skill_id: str | None = None
    default_research_type: str = "vulnerability"
    intel_required = False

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


class _ResearchLlmAgent(_ResearchAnalysisAgent):
    def _prompt_payload(
        self,
        dossier: dict[str, Any],
        research_context: ResearchContext,
    ) -> dict[str, Any]:
        services = [
            research_context.service_context(service)
            for service in research_context.service_by_id.values()
        ]
        return {
            "agent": self.agent_name,
            "research_type": self.default_research_type,
            "research_context": {
                "dossier": _compact_dossier(dossier),
                "allowed_evidence_ids": sorted(research_context.evidence_ids),
                "allowed_finding_ids": sorted(research_context.finding_ids),
                "allowed_endpoint_ids": sorted(research_context.endpoint_ids),
                "services": services,
                "existing_research_items": _existing_items_for_prompt(dossier),
                "intel": {
                    "status": research_context.intel.status,
                    "provider": research_context.intel.provider,
                    "records": research_context.intel.records_for_prompt(),
                },
            },
        }

    def _metadata(
        self,
        dossier: dict[str, Any],
        persisted: list[ResearchItem],
        intel_result: IntelQueryResult,
    ) -> dict[str, Any]:
        return {
            "agent": self.agent_name,
            "intel_status": intel_result.status,
            "intel_records": len(intel_result.records),
            "findings_considered": dossier["finding_count"],
            "services_analyzed": dossier["service_count"],
            "fingerprint_hint_count": len(dossier.get("fingerprint_texts", [])),
        }

    def _post_metadata(
        self, persisted: list[ResearchItem]
    ) -> dict[str, Any]:
        if self.agent_name == "research_vuln":
            cves = sorted(
                {cve for item in persisted for cve in (item.cve_refs or [])}
            )
            return {"cves": cves, "cve_count": len(cves)}
        if self.agent_name == "research_exposure":
            return {
                "exposure_titles": [item.title for item in persisted],
                "asset_identifier": (
                    persisted[0].asset_identifier if persisted else None
                ),
            }
        if self.agent_name == "research_exploit":
            return {
                "exploited_cves": sorted(
                    {cve for item in persisted for cve in (item.cve_refs or [])}
                ),
                "known_exploitation": sorted(
                    {
                        item.known_exploitation
                        for item in persisted
                        if item.known_exploitation
                    }
                ),
            }
        return {}

    def execute(self, context: AgentContext) -> AgentExecution:
        dossier = research_service.research_dossier(context.session, context.project)
        intel_result = context.intel_result
        if not isinstance(intel_result, IntelQueryResult):
            provider = context.intel_provider
            if not isinstance(provider, IntelProvider):
                provider = LocalIntelProvider(context.settings.intel)
            intel_result = provider.query(dossier)
            context.intel_result = intel_result
        metadata = self._metadata(dossier, [], intel_result)
        if self.intel_required and not intel_result.available:
            error = "Intel provider unavailable: " + "; ".join(intel_result.errors)
            return AgentExecution(
                output_summary={
                    **metadata,
                    "items_persisted": [],
                    "item_count": 0,
                    "llm_narrative": None,
                    "llm_error": None,
                    "failure_code": "intel_unavailable",
                    "intel_errors": list(intel_result.errors),
                    "rejected_candidates": [],
                },
                status="failed",
                error=error,
            )
        research_context = build_research_context(dossier, intel_result)
        system_prompt = build_system_prompt(
            RESEARCH_SPECIALIST_SYSTEM_PROMPT, context.skill
        )
        payload = self._prompt_payload(dossier, research_context)

        def _parse_strict(text: str) -> tuple[str | None, Any]:
            parsed = extract_json(text)
            if isinstance(parsed, dict):
                narrative_value = parsed.get("narrative") or parsed.get("summary")
                narrative = (
                    narrative_value.strip()
                    if isinstance(narrative_value, str) and narrative_value.strip()
                    else None
                )
                raw_items = parsed.get("items")
                if raw_items is None:
                    raw_items = parsed.get("research_items")
                if raw_items is None:
                    raw_items = []
                return narrative, raw_items
            if isinstance(parsed, list):
                return None, parsed
            return None, None

        response, llm_error = call_llm(
            context,
            system=system_prompt,
            user=json.dumps(payload, sort_keys=True, default=str),
        )
        if response is None:
            return AgentExecution(
                output_summary={
                    **metadata,
                    "items_persisted": [],
                    "item_count": 0,
                    "llm_narrative": None,
                    "llm_error": llm_error,
                    "failure_code": llm_failure_code(llm_error),
                    "rejected_candidates": [],
                    "llm_retry_count": 0,
                },
                status="failed",
                error=llm_error,
            )
        narrative, raw_items = _parse_strict(response.text)
        llm_retry_count = 0
        if raw_items is None:
            llm_retry_count = 1
            retry_payload = {
                **payload,
                "retry_constraints": {
                    "reason": "previous_response_invalid_or_truncated",
                    "max_items": 2,
                    "be_concise": True,
                    "return_only_closed_strict_json": True,
                },
            }
            retry_response, retry_error = call_llm(
                context,
                system=(
                    system_prompt
                    + "\n\nIMPORTANT RETRY: Your previous output was invalid or "
                    "truncated. Return only a smaller, valid, fully closed JSON object "
                    "with at most 2 items and concise text."
                ),
                user=json.dumps(retry_payload, sort_keys=True, default=str),
            )
            if retry_response is None:
                return AgentExecution(
                    output_summary={
                        **metadata,
                        "items_persisted": [],
                        "item_count": 0,
                        "llm_narrative": None,
                        "llm_error": retry_error,
                        "failure_code": llm_failure_code(retry_error),
                        "rejected_candidates": [],
                        "llm_retry_count": llm_retry_count,
                    },
                    status="failed",
                    error=retry_error,
                )
            response = retry_response
            narrative, raw_items = _parse_strict(response.text)
        if raw_items is None:
            error = "LLM returned invalid JSON or missing items list"
            return AgentExecution(
                output_summary={
                    **metadata,
                    "items_persisted": [],
                    "item_count": 0,
                    "llm_narrative": narrative,
                    "llm_error": error,
                    "failure_code": "llm_response_invalid",
                    "rejected_candidates": [],
                    "llm_retry_count": llm_retry_count,
                },
                status="failed",
                provider=response.provider,
                model=response.model,
                usage=response.usage,
                error=error,
            )
        verification = verify_research_candidates(
            raw_items,
            context=research_context,
            default_research_type=self.default_research_type,
        )
        persisted = self._persist_candidates(
            context,
            verification.accepted,
            source=f"llm:{self.agent_name}",
        )
        output = {
            **metadata,
            "items_persisted": [item.id for item in persisted],
            "item_count": len(persisted),
            "candidate_count": len(raw_items) if isinstance(raw_items, list) else 0,
            "accepted_count": len(verification.accepted),
            "rejected_count": len(verification.rejected),
            "rejected_candidates": verification.rejected,
            "llm_narrative": narrative,
            "llm_error": None,
            "failure_code": None,
            "llm_retry_count": llm_retry_count,
            **self._post_metadata(persisted),
        }
        return AgentExecution(
            output_summary=output,
            status="succeeded",
            provider=response.provider,
            model=response.model,
            usage=response.usage,
        )


class ResearchIntakeAgent(_ResearchAnalysisAgent):
    agent_name = "research_intake"
    default_skill_id = "research-intake"
    default_research_type = "correlation"

    def execute(self, context: AgentContext) -> AgentExecution:
        dossier = research_service.research_dossier(context.session, context.project)
        output = {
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
            "llm_narrative": None,
            "llm_error": None,
            "failure_code": None,
        }
        return AgentExecution(output_summary=output, status="succeeded")


class ResearchVulnAgent(_ResearchLlmAgent):
    agent_name = "research_vuln"
    default_skill_id = "research-vulnerability"
    default_research_type = "vulnerability"
    intel_required = True


class ResearchExposureAgent(_ResearchLlmAgent):
    agent_name = "research_exposure"
    default_skill_id = "research-exposure"
    default_research_type = "exposure"
    intel_required = False


class ResearchExploitAgent(_ResearchLlmAgent):
    agent_name = "research_exploit"
    default_skill_id = "research-exploitation"
    default_research_type = "exploitation"
    intel_required = True


class ResearchCorrelateAgent(_ResearchAnalysisAgent):
    agent_name = "research_correlate"
    default_skill_id = "research-correlation"
    default_research_type = "correlation"

    def execute(self, context: AgentContext) -> AgentExecution:
        all_items = research_service.list_research_items(
            context.session, project_id=context.project.id
        )
        linked_evidence = sum(len(item.evidence_ids or []) for item in all_items)
        linked_findings = sum(len(item.finding_ids or []) for item in all_items)
        output = {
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
            "llm_narrative": None,
            "llm_error": None,
            "failure_code": None,
        }
        return AgentExecution(output_summary=output, status="succeeded")


class ResearchQAAgent(_ResearchAnalysisAgent):
    agent_name = "research_validate"
    default_skill_id = "research-evidence-qa"
    default_research_type = "validation"

    def execute(self, context: AgentContext) -> AgentExecution:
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
            if item.cve_refs and any(
                not _CVE_RE.fullmatch(cve) for cve in item.cve_refs
            ):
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
        output = {
            "agent": self.agent_name,
            "items_checked": len(all_items),
            "supported_count": supported,
            "needs_review_count": needs_review,
            "issue_count": len(issues),
            "issues": issues,
            "llm_narrative": None,
            "llm_error": None,
            "failure_code": None,
        }
        return AgentExecution(output_summary=output, status="succeeded")


RESEARCH_SUITE_AGENTS: tuple[type[BaseAgent], ...] = (
    VulnerabilityIntelAgent,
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
    intel_status: str = "ok"
    intel_errors: list[str] = Field(default_factory=list)
    failure_codes: list[str] = Field(default_factory=list)


def run_research_analysis_suite(
    session: Any,
    *,
    settings: Settings,
    project_id: str,
    actor_id: str,
    provider: LLMProvider | None = None,
    intel_provider: IntelProvider | None = None,
) -> ResearchSuiteSummary:
    project = project_service.get_project(session, project_id)
    budgeted = (
        (
            BudgetedProvider(provider)
            if getattr(provider, "budget_managed", False)
            else BudgetedProvider(
                provider,
                max_calls=settings.llm.max_calls_per_analysis,
                max_total_tokens=settings.llm.max_total_tokens_per_analysis,
            )
        )
        if provider is not None
        else None
    )
    resolved_intel_provider = intel_provider or build_intel_provider(
        settings.intel
    )
    context = AgentContext(
        session=session,
        settings=settings,
        project=project,
        actor_id=actor_id,
        provider=budgeted,
        intel_provider=resolved_intel_provider,
    )
    outcomes: list[AgentOutcome] = []
    for agent_cls in RESEARCH_SUITE_AGENTS:
        outcomes.append(agent_cls().run(context))
    intel_result = context.intel_result
    if not isinstance(intel_result, IntelQueryResult):
        intel_result = resolved_intel_provider.query(
            research_service.research_dossier(session, project)
        )
        context.intel_result = intel_result
    failure_codes: list[str] = []
    if not intel_result.available:
        failure_codes.append("intel_unavailable")
    elif intel_result.errors:
        failure_codes.append("intel_provider_degraded")
    for outcome in outcomes:
        code = outcome.output_summary.get("failure_code")
        if isinstance(code, str) and code not in failure_codes:
            failure_codes.append(code)
    if provider is None and "llm_unavailable" not in failure_codes:
        failure_codes.append("llm_unavailable")
    research_outcomes = [
        outcome
        for outcome in outcomes
        if outcome.agent_name in LLM_RESEARCH_AGENTS
    ]
    research_successes = [
        outcome
        for outcome in research_outcomes
        if outcome.status in ("succeeded", "partial")
    ]
    if not research_successes:
        if (
            "llm_unavailable" in failure_codes
            or "intel_unavailable" in failure_codes
            or "llm_budget_exhausted" in failure_codes
        ):
            status = "partial"
        else:
            status = "failed"
        if "research_unavailable" not in failure_codes:
            failure_codes.append("research_unavailable")
    elif all(outcome.status == "succeeded" for outcome in outcomes) and intel_result.available:
        status = "succeeded"
    else:
        status = "partial"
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
        item_ids=[
            item.id
            for item in research_service.list_research_items(
                session, project_id=project_id
            )
        ],
        cve_count=snapshot["cve_count"],
        intel_status=intel_result.status,
        intel_errors=list(intel_result.errors),
        failure_codes=failure_codes,
    )
