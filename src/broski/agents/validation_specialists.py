"""Deterministic validation agents confirming or refuting research items."""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
from typing import Any

from pydantic import BaseModel, Field

from broski.agents.base import AgentContext, AgentExecution, AgentOutcome, BaseAgent
from broski.agents.providers.base import LLMProvider
from broski.core.config import Settings
from broski.domain import findings as findings_service
from broski.domain import projects as project_service
from broski.domain import research as research_service
from broski.domain import validation as validation_service
from broski.domain.validation_probes import safe_nuclei_parameters
from broski.domain.validation_rules import (
    ValidationAssessment,
    assess_research_item,
    precondition_checks,
)


class _ValidationAnalysisAgent(BaseAgent):
    default_skill_id: str | None = None

    def input_summary(self, context: AgentContext) -> dict[str, Any]:
        snapshot = validation_service.validation_snapshot(context.session, context.project)
        return {
            "project_id": context.project.id,
            "research_item_count": snapshot["research_item_count"],
            "validated_count": snapshot["validated_count"],
            "unvalidated_count": snapshot["unvalidated_count"],
        }

    def _run(self, context: AgentContext, dossier: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def execute(self, context: AgentContext) -> AgentExecution:
        dossier = research_service.research_dossier(context.session, context.project)
        output = self._run(context, dossier)
        return AgentExecution(
            output_summary={"agent": self.agent_name, **output},
            status="succeeded",
        )


class ValidationIntakeAgent(_ValidationAnalysisAgent):
    agent_name = "validation_intake"
    default_skill_id = "validation-intake"

    def _run(self, context: AgentContext, dossier: dict[str, Any]) -> dict[str, Any]:
        items = research_service.list_research_items(context.session, project_id=context.project.id)
        snapshot = validation_service.validation_snapshot(context.session, context.project)
        by_type = Counter(item.research_type for item in items)
        return {
            "research_item_count": len(items),
            "validated_count": snapshot["validated_count"],
            "unvalidated_count": snapshot["unvalidated_count"],
            "by_type": dict(sorted(by_type.items())),
            "queue": [
                {
                    "research_item_id": item.id,
                    "title": item.title,
                    "research_type": item.research_type,
                    "confidence": item.confidence,
                    "known_exploitation": item.known_exploitation,
                }
                for item in items[:200]
            ],
            "gaps": validation_service.derive_validation_gaps(context.session, context.project),
        }


class ValidationEvidenceAgent(_ValidationAnalysisAgent):
    agent_name = "validation_evidence"
    default_skill_id = "validation-evidence"

    def _run(self, context: AgentContext, dossier: dict[str, Any]) -> dict[str, Any]:
        items = research_service.list_research_items(context.session, project_id=context.project.id)
        ordered = sorted(items, key=lambda item: (item.research_type == "exploitation", item.title))
        parent_results: dict[str, ValidationAssessment] = {}
        records: list[dict[str, Any]] = []
        verdicts: Counter[str] = Counter()
        for item in ordered:
            assessment = assess_research_item(item, dossier, parent_results)
            if assessment.verdict == "confirmed" and (
                assessment.evidence_ids or assessment.finding_ids
            ):
                finding = findings_service.upsert_finding_from_validation(
                    context.session,
                    actor_id=context.actor_id,
                    project_id=context.project.id,
                    research_item=item,
                    rationale=assessment.rationale,
                    evidence_ids=list(assessment.evidence_ids),
                    confidence=assessment.confidence,
                    validation_method=assessment.validation_method,
                )
                finding_ids = sorted({*assessment.finding_ids, finding.id})
                assessment = replace(assessment, finding_ids=finding_ids)
            parent_results[item.id] = assessment
            record = validation_service.record_validation_result(
                context.session,
                actor_id=context.actor_id,
                project_id=context.project.id,
                research_item=item,
                verdict=assessment.verdict,
                confidence=assessment.confidence,
                rationale=assessment.rationale,
                validation_method=assessment.validation_method,
                evidence_ids=assessment.evidence_ids,
                finding_ids=assessment.finding_ids,
                source=self.agent_name,
                details=assessment.details,
            )
            verdicts[record.verdict] += 1
            records.append(
                {
                    "record_id": record.id,
                    "research_item_id": item.id,
                    "title": item.title,
                    "verdict": record.verdict,
                    "confidence": record.confidence,
                }
            )
        probe_matches: list[dict[str, Any]] = []
        if context.settings.validation_probes.enabled:
            from broski.tools import gateway as gateway_module

            params = safe_nuclei_parameters(context.settings.validation_probes)
            for item in items:
                if not (item.cve_refs and item.asset_identifier and params):
                    continue
                try:
                    job = gateway_module.submit_tool_job(
                        context.session,
                        settings=context.settings,
                        actor_id=context.actor_id,
                        project_id=context.project.id,
                        method="nuclei_validate",
                        target=item.asset_identifier,
                        port=item.port,
                        protocol=item.protocol or "tcp",
                        parameters=params,
                        execute_sync=True,
                    )
                except Exception as exc:
                    probe_matches.append(
                        {"research_item_id": item.id, "status": "error", "error": str(exc)}
                    )
                    continue
                result = job.result_summary or {}
                finding_ids = list(result.get("finding_ids") or [])
                evidence_ids = [
                    str(entry["id"])
                    for entry in result.get("evidence", [])
                    if isinstance(entry, dict) and isinstance(entry.get("id"), str)
                ]
                if job.status == "succeeded" and finding_ids:
                    record = validation_service.record_validation_result(
                        context.session,
                        actor_id=context.actor_id,
                        project_id=context.project.id,
                        research_item=item,
                        verdict="confirmed",
                        confidence="medium",
                        rationale=(
                            "Nuclei safe validation template matched the target and "
                            "produced evidence."
                        ),
                        validation_method="nuclei_validate",
                        evidence_ids=evidence_ids,
                        finding_ids=finding_ids,
                        source=self.agent_name,
                        details={
                            "probe": "nuclei_validate",
                            "job_id": job.id,
                            "match_count": len(finding_ids),
                        },
                    )
                    probe_matches.append(
                        {
                            "research_item_id": item.id,
                            "job_id": job.id,
                            "validation_record_id": record.id,
                            "finding_count": len(finding_ids),
                        }
                    )
                else:
                    probe_matches.append(
                        {"research_item_id": item.id, "job_id": job.id, "status": job.status}
                    )
        return {
            "items_assessed": len(items),
            "record_count": len(records),
            "by_verdict": dict(sorted(verdicts.items())),
            "records": records,
            "validation_probes": probe_matches,
        }


class ValidationPreconditionAgent(_ValidationAnalysisAgent):
    agent_name = "validation_precondition"
    default_skill_id = "validation-preconditions"

    def _run(self, context: AgentContext, dossier: dict[str, Any]) -> dict[str, Any]:
        items = research_service.list_research_items(context.session, project_id=context.project.id)
        checked = 0
        unmet = 0
        results: list[dict[str, Any]] = []
        for item in items:
            record = validation_service.get_validation_record_for_item(
                context.session,
                project_id=context.project.id,
                research_item_id=item.id,
            )
            if record is None:
                continue
            checks = precondition_checks(item, dossier)
            if not checks:
                continue
            checked += 1
            unmet_count = sum(1 for check in checks if check.get("met") is False)
            unmet += unmet_count
            validation_service.merge_validation_details(
                context.session,
                actor_id=context.actor_id,
                record=record,
                details={"precondition_checks": checks},
            )
            results.append(
                {
                    "record_id": record.id,
                    "research_item_id": item.id,
                    "title": item.title,
                    "checks": checks,
                    "unmet_count": unmet_count,
                }
            )
        return {
            "items_checked": checked,
            "unmet_preconditions": unmet,
            "results": results,
        }


class ValidationQAAgent(_ValidationAnalysisAgent):
    agent_name = "validation_qa"
    default_skill_id = "validation-qa"

    def _run(self, context: AgentContext, dossier: dict[str, Any]) -> dict[str, Any]:
        items = research_service.list_research_items(context.session, project_id=context.project.id)
        issues: list[dict[str, Any]] = []
        for item in items:
            record = validation_service.get_validation_record_for_item(
                context.session,
                project_id=context.project.id,
                research_item_id=item.id,
            )
            if record is None:
                issues.append(
                    {
                        "research_item_id": item.id,
                        "title": item.title,
                        "issues": ["missing_validation_record"],
                    }
                )
                continue
            record_issues: list[str] = []
            if record.verdict in ("confirmed", "refuted") and not (
                record.evidence_ids or record.finding_ids
            ):
                record_issues.append("verdict_without_evidence")
            if (item.source or "").startswith("llm:") and not (
                record.evidence_ids or record.finding_ids
            ):
                record_issues.append("llm_item_without_evidence")
            if not (record.rationale or "").strip():
                record_issues.append("missing_rationale")
            if record_issues:
                validation_service.record_validation_result(
                    context.session,
                    actor_id=context.actor_id,
                    project_id=context.project.id,
                    research_item=item,
                    verdict="needs_review",
                    confidence="low",
                    rationale=(
                        "Validation QA requires analyst review: " + ", ".join(record_issues)
                    ),
                    validation_method="qa_review",
                    evidence_ids=list(record.evidence_ids or []),
                    finding_ids=list(record.finding_ids or []),
                    source=self.agent_name,
                    details={"qa": {"issues": record_issues}},
                )
                issues.append(
                    {
                        "research_item_id": item.id,
                        "title": item.title,
                        "issues": record_issues,
                    }
                )
            else:
                validation_service.merge_validation_details(
                    context.session,
                    actor_id=context.actor_id,
                    record=record,
                    details={"qa": {"issues": []}},
                )
        snapshot = validation_service.validation_snapshot(context.session, context.project)
        return {
            "records_checked": snapshot["record_count"],
            "issue_count": len(issues),
            "issues": issues,
            "by_verdict": snapshot["by_verdict"],
        }


class ValidationStrategyAgent(_ValidationAnalysisAgent):
    agent_name = "validation_strategy"
    default_skill_id = "validation-strategy"

    def _run(self, context: AgentContext, dossier: dict[str, Any]) -> dict[str, Any]:
        items = research_service.list_research_items(context.session, project_id=context.project.id)
        records = validation_service.list_validation_records(
            context.session, project_id=context.project.id
        )
        item_by_id = {item.id: item for item in items}
        record_by_item = {record.research_item_id: record for record in records}
        confirmed: list[dict[str, Any]] = []
        refuted: list[dict[str, Any]] = []
        needs_work: list[dict[str, Any]] = []
        for item in items:
            record = record_by_item.get(item.id)
            entry = {
                "research_item_id": item.id,
                "title": item.title,
                "research_type": item.research_type,
                "cve_refs": list(item.cve_refs or []),
                "confidence": record.confidence if record else item.confidence,
                "verdict": record.verdict if record else "unvalidated",
            }
            if record is None or record.verdict in ("inconclusive", "needs_review", "error"):
                steps = (item.details or {}).get("validation_steps")
                entry["validation_steps"] = steps if isinstance(steps, list) else []
                entry["remaining_reason"] = (
                    record.rationale if record else "No validation record yet."
                )
                needs_work.append(entry)
            elif record.verdict == "confirmed":
                confirmed.append(entry)
            elif record.verdict == "refuted":
                refuted.append(entry)
        return {
            "confirmed_count": len(confirmed),
            "refuted_count": len(refuted),
            "needs_validation_count": len(needs_work),
            "confirmed_items": confirmed,
            "refuted_items": refuted,
            "needs_validation_items": needs_work,
            "ready_for_next_phase": [entry["research_item_id"] for entry in confirmed],
            "research_items_total": len(item_by_id),
            "gaps": validation_service.derive_validation_gaps(context.session, context.project),
        }


VALIDATION_SUITE_AGENTS: tuple[type[_ValidationAnalysisAgent], ...] = (
    ValidationIntakeAgent,
    ValidationEvidenceAgent,
    ValidationPreconditionAgent,
    ValidationQAAgent,
    ValidationStrategyAgent,
)


class ValidationSuiteSummary(BaseModel):
    project_id: str
    status: str
    agents: list[str] = Field(default_factory=list)
    agent_run_ids: list[str] = Field(default_factory=list)
    outputs: list[dict[str, Any]] = Field(default_factory=list)
    research_item_count: int = 0
    record_count: int = 0
    record_ids: list[str] = Field(default_factory=list)
    confirmed_count: int = 0
    refuted_count: int = 0
    inconclusive_count: int = 0
    needs_review_count: int = 0
    error_count: int = 0
    gaps: list[dict[str, Any]] = Field(default_factory=list)


def run_validation_analysis_suite(
    session: Any,
    *,
    settings: Settings,
    project_id: str,
    actor_id: str,
    provider: LLMProvider | None = None,
) -> ValidationSuiteSummary:
    project = project_service.get_project(session, project_id)
    context = AgentContext(
        session=session,
        settings=settings,
        project=project,
        actor_id=actor_id,
        provider=provider,
    )
    outcomes: list[AgentOutcome] = []
    for agent_cls in VALIDATION_SUITE_AGENTS:
        outcomes.append(agent_cls().run(context))
    statuses = [outcome.status for outcome in outcomes]
    status = "succeeded" if all(status == "succeeded" for status in statuses) else "failed"
    snapshot = validation_service.validation_snapshot(session, project)
    by_verdict = snapshot["by_verdict"]
    return ValidationSuiteSummary(
        project_id=project_id,
        status=status,
        agents=[outcome.agent_name for outcome in outcomes],
        agent_run_ids=[outcome.run_id for outcome in outcomes],
        outputs=[outcome.output_summary for outcome in outcomes],
        research_item_count=snapshot["research_item_count"],
        record_count=snapshot["record_count"],
        record_ids=[record["id"] for record in snapshot["records"]],
        confirmed_count=by_verdict.get("confirmed", 0),
        refuted_count=by_verdict.get("refuted", 0),
        inconclusive_count=by_verdict.get("inconclusive", 0),
        needs_review_count=by_verdict.get("needs_review", 0),
        error_count=by_verdict.get("error", 0),
        gaps=snapshot["gaps"],
    )
