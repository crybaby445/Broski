"""Master orchestrator that runs specialist agents in order."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from broski.agents.base import AgentContext, AgentExecution, AgentOutcome, BaseAgent
from broski.agents.evidence_validator import EvidenceValidatorAgent
from broski.agents.providers.base import LLMProvider
from broski.agents.providers.budget import BudgetedProvider
from broski.agents.recon import ReconAgent
from broski.agents.risk_analyst import RiskAnalystAgent
from broski.agents.vuln_analyst import VulnAnalystAgent
from broski.core.config import Settings
from broski.db.models import Evidence
from broski.domain import findings as findings_service
from broski.domain import jobs as job_service
from broski.domain import projects as project_service
from broski.domain.audit import record_audit_event


class AnalysisSummary(BaseModel):
    project_id: str
    status: str
    agents: list[str] = Field(default_factory=list)
    agent_run_ids: list[str] = Field(default_factory=list)
    findings_analyzed: int = 0
    findings_supported: int = 0
    findings_needs_review: int = 0
    findings_unverified: int = 0
    risk_assessments: int = 0
    llm_used: bool = False
    llm_calls: int = 0
    llm_total_tokens: int = 0
    llm_errors: list[str] = Field(default_factory=list)


def _as_int(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _aggregate_usage(outcomes: list[AgentOutcome]) -> dict[str, Any]:
    totals: dict[str, int] = {}
    for outcome in outcomes:
        for key, value in outcome.usage.items():
            if isinstance(value, int) and not isinstance(value, bool):
                totals[key] = totals.get(key, 0) + value
    return totals


class OrchestratorAgent(BaseAgent):
    agent_name = "orchestrator"

    def input_summary(self, context: AgentContext) -> dict[str, Any]:
        findings = findings_service.list_findings(
            context.session, project_id=context.project.id
        )
        jobs = job_service.list_jobs(context.session, project_id=context.project.id)
        evidence_count = context.session.scalar(
            select(func.count())
            .select_from(Evidence)
            .where(Evidence.project_id == context.project.id)
        )
        return {
            "project_id": context.project.id,
            "findings": len(findings),
            "jobs": len(jobs),
            "evidence": _as_int(evidence_count),
        }

    def execute(self, context: AgentContext) -> AgentExecution:
        specialist_outcomes: list[AgentOutcome] = []
        for agent in (
            ReconAgent(),
            VulnAnalystAgent(),
            EvidenceValidatorAgent(),
            RiskAnalystAgent(),
        ):
            specialist_outcomes.append(agent.run(context))

        vuln_output = specialist_outcomes[1].output_summary
        evidence_output = specialist_outcomes[2].output_summary
        risk_output = specialist_outcomes[3].output_summary

        entries = [
            {
                "agent_name": outcome.agent_name,
                "run_id": outcome.run_id,
                "status": outcome.status,
                "error": outcome.error,
            }
            for outcome in specialist_outcomes
        ]
        llm_errors: list[str] = []
        for outcome in specialist_outcomes:
            llm_error = outcome.output_summary.get("llm_error")
            if isinstance(llm_error, str) and llm_error:
                llm_errors.append(f"{outcome.agent_name}: {llm_error}")
            if outcome.status == "failed" and outcome.error:
                llm_errors.append(f"{outcome.agent_name}: {outcome.error}")
        llm_used = any(outcome.provider is not None for outcome in specialist_outcomes)
        statuses = [outcome.status for outcome in specialist_outcomes]
        if all(status == "succeeded" for status in statuses):
            orchestrator_status = "succeeded"
        elif any(status in ("succeeded", "partial") for status in statuses):
            orchestrator_status = "partial"
        else:
            orchestrator_status = "failed"

        budgeted = context.provider if isinstance(context.provider, BudgetedProvider) else None
        output = {
            "agents": entries,
            "findings_analyzed": _as_int(vuln_output.get("findings_analyzed")),
            "findings_supported": _as_int(evidence_output.get("supported")),
            "findings_needs_review": _as_int(evidence_output.get("needs_review")),
            "findings_unverified": _as_int(evidence_output.get("unverified")),
            "risk_assessments": _as_int(risk_output.get("risk_assessments")),
            "priority_counts": risk_output.get("priority_counts", {}),
            "llm_used": llm_used,
            "llm_calls": budgeted.calls if budgeted is not None else 0,
            "llm_total_tokens": budgeted.total_tokens if budgeted is not None else 0,
            "llm_errors": llm_errors,
        }
        error = "; ".join(llm_errors) if llm_errors else None
        return AgentExecution(
            output_summary=output,
            status=orchestrator_status,
            usage=_aggregate_usage(specialist_outcomes),
            error=error,
        )


def run_project_analysis(
    session: Session,
    *,
    settings: Settings,
    project_id: str,
    actor_id: str,
    provider: LLMProvider | None = None,
) -> AnalysisSummary:
    project = project_service.get_project(session, project_id)
    budgeted_provider: BudgetedProvider | None = None
    if provider is not None:
        budgeted_provider = BudgetedProvider(
            provider,
            max_calls=settings.llm.max_calls_per_analysis,
            max_total_tokens=settings.llm.max_total_tokens_per_analysis,
        )
    context = AgentContext(
        session=session,
        settings=settings,
        project=project,
        actor_id=actor_id,
        provider=budgeted_provider,
    )
    orchestrator = OrchestratorAgent()
    outcome = orchestrator.run(context)
    output = outcome.output_summary
    specialist_agents = output.get("agents")
    agents = ["orchestrator"]
    agent_run_ids = [outcome.run_id]
    if isinstance(specialist_agents, list):
        for entry in specialist_agents:
            if isinstance(entry, dict):
                name = entry.get("agent_name")
                run_id = entry.get("run_id")
                if isinstance(name, str):
                    agents.append(name)
                if isinstance(run_id, str):
                    agent_run_ids.append(run_id)
    llm_errors_raw = output.get("llm_errors")
    llm_errors = [
        item for item in llm_errors_raw if isinstance(item, str)
    ] if isinstance(llm_errors_raw, list) else []
    summary = AnalysisSummary(
        project_id=project.id,
        status=outcome.status,
        agents=agents,
        agent_run_ids=agent_run_ids,
        findings_analyzed=_as_int(output.get("findings_analyzed")),
        findings_supported=_as_int(output.get("findings_supported")),
        findings_needs_review=_as_int(output.get("findings_needs_review")),
        findings_unverified=_as_int(output.get("findings_unverified")),
        risk_assessments=_as_int(output.get("risk_assessments")),
        llm_used=bool(output.get("llm_used", False)),
        llm_calls=_as_int(output.get("llm_calls")),
        llm_total_tokens=_as_int(output.get("llm_total_tokens")),
        llm_errors=llm_errors,
    )
    record_audit_event(
        session,
        actor_id=actor_id,
        action="analysis.completed",
        entity_type="project",
        entity_id=project.id,
        project_id=project.id,
        details=summary.model_dump(),
    )
    session.commit()
    return summary
