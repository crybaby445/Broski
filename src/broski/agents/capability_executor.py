"""Deterministic execution of non-tool capability manifests."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from broski.agents.base import AgentContext
from broski.agents.contracts import (
    AnalysisSummaryPayload,
    CapabilityManifest,
    EvidenceSummaryPayload,
    ExploitationCandidatesPayload,
    HandoffPayload,
    ReconSummaryPayload,
    ReportInputPayload,
    ResearchItemsPayload,
    ValidationVerdictsPayload,
)
from broski.agents.evidence_validator import EvidenceValidatorAgent
from broski.agents.providers.base import LLMProvider
from broski.agents.providers.budget import BudgetedProvider
from broski.agents.recon_specialists import run_recon_analysis_suite
from broski.agents.research_specialists import run_research_analysis_suite
from broski.agents.risk_analyst import RiskAnalystAgent
from broski.agents.validation_specialists import run_validation_analysis_suite
from broski.agents.vuln_analyst import VulnAnalystAgent
from broski.core.config import Settings
from broski.core.errors import BroskiError, NotFoundError, ValidationError
from broski.db.models import (
    Asset,
    EntityLinkRecord,
    Evidence,
    Finding,
    ReconCoverage,
    ReconEndpoint,
    ReconLead,
    ResearchItem,
    Service,
    ValidationRecord,
)
from broski.domain import capabilities as capability_service
from broski.domain import evidence as evidence_service
from broski.domain import exploitation as exploitation_service
from broski.domain import findings as findings_service
from broski.domain import projects as project_service
from broski.domain import recon as recon_service
from broski.domain import reports as reports_service
from broski.domain import research as research_service
from broski.domain import validation as validation_service
from broski.domain.assessments import effective_project


@dataclass
class CapabilityExecutionResult:
    capability_id: str
    domain: str
    status: str = "completed"
    handoff: HandoffPayload = field(default_factory=lambda: ReconSummaryPayload())
    summary: dict[str, Any] = field(default_factory=dict)
    llm_calls: int = 0
    llm_total_tokens: int = 0


def _count(db: Session, model: Any, project_id: str) -> int:
    return int(
        db.scalar(select(func.count()).select_from(model).where(model.project_id == project_id))
        or 0
    )


def missing_preconditions(
    db: Session, *, project: Any, capability: CapabilityManifest
) -> list[str]:
    project = effective_project(project)
    missing: list[str] = []
    for precondition in capability.preconditions:
        if precondition == "authorization_present":
            if project.authorization is None:
                missing.append(precondition)
        elif precondition == "scope_allow":
            if not any(rule.action == "allow" for rule in project.scope_rules):
                missing.append(precondition)
        elif precondition == "autonomous_lab_enabled":
            from broski.domain import assessments as assessments_service

            assessment = assessments_service.latest_assessment(db, project.id)
            if assessment is None or not getattr(assessment, "lab_allow_llm_poc", False):
                missing.append(precondition)
        elif precondition == "confirmed_validation_record":
            exists = db.scalars(
                select(ValidationRecord.id)
                .where(
                    ValidationRecord.project_id == project.id,
                    ValidationRecord.verdict == "confirmed",
                )
                .limit(1)
            ).first()
            if exists is None:
                missing.append(precondition)
        elif precondition == "findings_present":
            if _count(db, Finding, project.id) == 0:
                missing.append(precondition)
        elif precondition == "research_items_present":
            if _count(db, ResearchItem, project.id) == 0:
                missing.append(precondition)
        elif precondition == "recon_context_present":
            context_count = sum(
                _count(db, model, project.id)
                for model in (
                    Asset,
                    Service,
                    ReconEndpoint,
                    ReconCoverage,
                    ReconLead,
                    Finding,
                    Evidence,
                )
            )
            if context_count == 0:
                missing.append(precondition)
        else:
            missing.append(precondition)
    return missing


def _check_preconditions(db: Session, *, project: Any, capability: CapabilityManifest) -> None:
    missing = missing_preconditions(db, project=project, capability=capability)
    if missing:
        raise BroskiError(
            f"Capability '{capability.id}' preconditions not met: {', '.join(missing)}",
            code="capability_precondition_failed",
            status_code=422,
            details={
                "capability_id": capability.id,
                "missing_preconditions": missing,
            },
        )


def _recon_payload(db: Session, *, project: Any, suite_status: str) -> ReconSummaryPayload:
    snapshot = recon_service.recon_snapshot(db, project)
    gaps = recon_service.derive_recon_gaps(db, project)
    evidence_ids = [
        item.id for item in evidence_service.list_evidence(db, project_id=project.id)[:100]
    ]
    return ReconSummaryPayload(
        asset_count=snapshot["asset_count"],
        service_count=snapshot["service_count"],
        endpoint_count=snapshot["endpoint_count"],
        coverage_count=snapshot["coverage_count"],
        lead_count=snapshot["lead_count"],
        asset_ids=[str(item["id"]) for item in snapshot["assets"][:100]],
        service_ids=[str(item["id"]) for item in snapshot["services"][:100]],
        evidence_ids=[str(item) for item in evidence_ids],
        gap_codes=[str(gap.get("code")) for gap in gaps],
        summary=(
            f"Recon capability {suite_status}: assets={snapshot['asset_count']}, "
            f"services={snapshot['service_count']}, "
            f"endpoints={snapshot['endpoint_count']}, gaps={len(gaps)}"
        ),
    )


def _research_payload(db: Session, *, project: Any, suite_status: str) -> ResearchItemsPayload:
    snapshot = research_service.research_snapshot(db, project)
    items = research_service.list_research_items(db, project_id=project.id)
    gaps = research_service.derive_research_gaps(db, project)
    cves = sorted({cve for item in items for cve in (item.cve_refs or [])})
    return ResearchItemsPayload(
        item_count=snapshot["item_count"],
        item_ids=[item.id for item in items[:100]],
        cve_refs=cves,
        gap_codes=[str(gap.get("code")) for gap in gaps],
        summary=(
            f"Research capability {suite_status}: items={snapshot['item_count']}, "
            f"cves={len(cves)}, gaps={len(gaps)}"
        ),
    )


def _validation_payload(
    db: Session, *, project: Any, suite_status: str
) -> ValidationVerdictsPayload:
    records = validation_service.list_validation_records(db, project_id=project.id)
    verdicts = Counter(record.verdict for record in records)
    by_verdict: dict[str, list[str]] = {}
    for record in records:
        by_verdict.setdefault(record.verdict, []).append(record.id)
    return ValidationVerdictsPayload(
        record_ids=[record.id for record in records],
        confirmed_ids=sorted(by_verdict.get("confirmed", [])),
        refuted_ids=sorted(by_verdict.get("refuted", [])),
        inconclusive_ids=sorted(by_verdict.get("inconclusive", [])),
        needs_review_ids=sorted(by_verdict.get("needs_review", [])),
        verdict_counts=dict(sorted(verdicts.items())),
        summary=(
            f"Validation capability {suite_status}: records={len(records)}, "
            f"verdicts={dict(sorted(verdicts.items()))}"
        ),
    )


def _exploitation_payload(
    db: Session, *, project: Any, sweep: dict[str, Any]
) -> ExploitationCandidatesPayload:
    requests = exploitation_service.list_exploitation_requests(db, project_id=project.id)
    approved_count = sum(1 for item in requests if item.status == "approved")
    completed_count = sum(1 for item in requests if item.status == "completed")
    return ExploitationCandidatesPayload(
        request_ids=[str(item) for item in sweep.get("request_ids", [])],
        pending_count=int(sweep.get("pending_approval", 0) or 0),
        approved_count=approved_count,
        completed_count=completed_count,
        summary=(
            f"Exploitation sweep mode={sweep.get('mode')}: "
            f"confirmed={sweep.get('confirmed_records', 0)}, "
            f"prepared={sweep.get('prepared', 0)}, "
            f"pending={sweep.get('pending_approval', 0)}, "
            f"executed={sweep.get('executed', 0)}, "
            f"skipped={sweep.get('skipped', 0)}"
        ),
    )


def execute_capability(
    db: Session,
    *,
    settings: Settings,
    project_id: str,
    capability_id: str,
    actor_id: str,
    parameters: dict[str, Any] | None = None,
    provider: LLMProvider | None = None,
) -> CapabilityExecutionResult:
    parameters = dict(parameters or {})
    project = project_service.get_project(db, project_id)
    capability = capability_service.get_capability(capability_id)
    if capability is None:
        raise NotFoundError(
            f"Capability '{capability_id}' not found",
            code="unknown_agent_capability",
        )
    if capability.tool_methods:
        raise ValidationError(
            f"Tool capability '{capability_id}' must execute through request_tool/gateway",
            code="capability_requires_gateway",
        )
    _check_preconditions(db, project=project, capability=capability)

    if capability.id == "recon_analysis":
        recon_suite = run_recon_analysis_suite(
            db,
            settings=settings,
            project_id=project.id,
            actor_id=actor_id,
            provider=provider,
        )
        payload: HandoffPayload = _recon_payload(
            db, project=project, suite_status=recon_suite.status
        )
        return CapabilityExecutionResult(
            capability_id=capability.id,
            domain=capability.domain.value,
            status=recon_suite.status,
            handoff=payload,
            summary=payload.model_dump(mode="json"),
            llm_calls=recon_suite.llm_calls,
            llm_total_tokens=recon_suite.llm_total_tokens,
        )

    if capability.id == "research_intelligence":
        research_suite = run_research_analysis_suite(
            db,
            settings=settings,
            project_id=project.id,
            actor_id=actor_id,
            provider=provider,
        )
        payload = _research_payload(db, project=project, suite_status=research_suite.status)
        return CapabilityExecutionResult(
            capability_id=capability.id,
            domain=capability.domain.value,
            status=research_suite.status,
            handoff=payload,
            summary=payload.model_dump(mode="json"),
            llm_calls=research_suite.llm_calls,
            llm_total_tokens=research_suite.llm_total_tokens,
        )

    if capability.id == "validation_evidence":
        validation_suite = run_validation_analysis_suite(
            db,
            settings=settings,
            project_id=project.id,
            actor_id=actor_id,
            provider=provider,
        )
        payload = _validation_payload(db, project=project, suite_status=validation_suite.status)
        return CapabilityExecutionResult(
            capability_id=capability.id,
            domain=capability.domain.value,
            status=validation_suite.status,
            handoff=payload,
            summary=payload.model_dump(mode="json"),
        )

    if capability.id == "analysis_findings":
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
            session=db,
            settings=settings,
            project=project,
            actor_id=actor_id,
            provider=budgeted,
        )
        vuln_outcome = VulnAnalystAgent().run(context)
        evidence_outcome = EvidenceValidatorAgent().run(context)
        risk_outcome = RiskAnalystAgent().run(context)
        findings = findings_service.list_findings(db, project_id=project.id)
        evidence_ids = sorted(
            {
                evidence_id
                for finding in findings
                for evidence_id in (finding.evidence_ids or [])
                if isinstance(evidence_id, str)
            }
        )
        priority_counts = dict(risk_outcome.output_summary.get("priority_counts") or {})
        payload = AnalysisSummaryPayload(
            finding_count=len(findings),
            findings_analyzed=int(vuln_outcome.output_summary.get("findings_analyzed") or 0),
            findings_supported=int(evidence_outcome.output_summary.get("supported") or 0),
            findings_needs_review=int(evidence_outcome.output_summary.get("needs_review") or 0),
            findings_unverified=int(evidence_outcome.output_summary.get("unverified") or 0),
            risk_assessments=int(risk_outcome.output_summary.get("risk_assessments") or 0),
            priority_counts={str(k): int(v) for k, v in priority_counts.items()},
            finding_ids=[finding.id for finding in findings[:200]],
            evidence_ids=evidence_ids,
            summary=(
                f"Analysis capability: findings={len(findings)}, "
                f"supported={evidence_outcome.output_summary.get('supported', 0)}, "
                f"priority_counts={priority_counts}"
            ),
        )
        return CapabilityExecutionResult(
            capability_id=capability.id,
            domain=capability.domain.value,
            status=(
                "completed"
                if all(
                    item.status in ("succeeded", "partial")
                    for item in (vuln_outcome, evidence_outcome, risk_outcome)
                )
                else "failed"
            ),
            handoff=payload,
            summary=payload.model_dump(mode="json"),
            llm_calls=budgeted.calls if budgeted is not None else 0,
            llm_total_tokens=budgeted.total_tokens if budgeted is not None else 0,
        )

    if capability.id == "evidence_review":
        context = AgentContext(
            session=db,
            settings=settings,
            project=project,
            actor_id=actor_id,
            provider=None,
        )
        review = EvidenceValidatorAgent().run(context)
        evidences = evidence_service.list_evidence(db, project_id=project.id)
        link_count = int(
            db.scalar(
                select(func.count())
                .select_from(EntityLinkRecord)
                .where(EntityLinkRecord.project_id == project.id)
            )
            or 0
        )
        payload = EvidenceSummaryPayload(
            evidence_ids=[item.id for item in evidences[:200]],
            entity_link_count=link_count,
            summary=(
                f"Evidence review: evidence={len(evidences)}, links={link_count}, "
                f"supported={review.output_summary.get('supported', 0)}, "
                f"needs_review={review.output_summary.get('needs_review', 0)}"
            ),
        )
        return CapabilityExecutionResult(
            capability_id=capability.id,
            domain=capability.domain.value,
            status="completed",
            handoff=payload,
            summary=payload.model_dump(mode="json"),
        )

    if capability.id == "autonomous_lab_command":
        from broski.domain.exploit_artifact_execution import execute_lab_command

        target = str(parameters.get("target") or "").strip()
        command = str(parameters.get("command") or "").strip()
        if not target:
            raise ValidationError(
                "autonomous_lab_command requires a target",
                code="lab_command_target_required",
            )
        if not command:
            raise ValidationError(
                "autonomous_lab_command requires a command",
                code="lab_command_required",
            )
        raw_port = parameters.get("port")
        port = None
        if raw_port is not None:
            if isinstance(raw_port, bool) or not isinstance(raw_port, int):
                raise ValidationError(
                    "autonomous_lab_command port must be an integer",
                    code="invalid_lab_command_parameters",
                )
            if not 1 <= raw_port <= 65535:
                raise ValidationError(
                    "autonomous_lab_command port must be between 1 and 65535",
                    code="invalid_lab_command_parameters",
                )
            port = raw_port
        protocol = str(parameters.get("protocol") or "tcp").lower()
        if protocol not in ("tcp", "udp"):
            raise ValidationError(
                "autonomous_lab_command protocol must be tcp or udp",
                code="invalid_lab_command_parameters",
            )
        raw_timeout = parameters.get("timeout_seconds", 60)
        try:
            timeout_seconds = float(raw_timeout)
        except (TypeError, ValueError) as exc:
            raise ValidationError(
                "autonomous_lab_command timeout_seconds must be numeric",
                code="invalid_lab_command_parameters",
            ) from exc
        if not 1 <= timeout_seconds <= 300:
            raise ValidationError(
                "autonomous_lab_command timeout_seconds must be between 1 and 300",
                code="invalid_lab_command_parameters",
            )
        lab_result = execute_lab_command(
            db,
            settings=settings,
            actor_id=actor_id,
            project_id=project.id,
            target=target,
            port=port,
            protocol=protocol,
            command=command,
            confirm=True,
            timeout_seconds=timeout_seconds,
        )
        payload = EvidenceSummaryPayload(
            evidence_ids=[str(lab_result["evidence_id"])],
            summary=f"Autonomous lab command executed on {target}:{port or ''}",
        )
        return CapabilityExecutionResult(
            capability_id=capability.id,
            domain=capability.domain.value,
            status="completed",
            handoff=payload,
            summary={
                **payload.model_dump(mode="json"),
                "result": lab_result.get("result", {}),
            },
        )

    if capability.id == "exploitation_sweep":
        sweep = exploitation_service.run_exploitation_sweep(
            db,
            settings=settings,
            project_id=project.id,
            actor_id=actor_id,
        )
        payload = _exploitation_payload(db, project=project, sweep=sweep)
        return CapabilityExecutionResult(
            capability_id=capability.id,
            domain=capability.domain.value,
            status="completed",
            handoff=payload,
            summary=payload.model_dump(mode="json"),
        )

    if capability.id == "reporting_draft":
        report_type = str(parameters.get("report_type", "technical"))
        report = reports_service.generate_report(
            db,
            actor_id=actor_id,
            project_id=project.id,
            report_type=report_type,
        )
        payload = ReportInputPayload(
            report_id=report.id,
            report_type=report.report_type,
            status=report.status,
            flagged_finding_ids=list(report.flagged_finding_ids or []),
            summary=(
                f"Reporting draft capability: report {report.id} "
                f"type={report.report_type} status={report.status}"
            ),
        )
        return CapabilityExecutionResult(
            capability_id=capability.id,
            domain=capability.domain.value,
            status="completed",
            handoff=payload,
            summary=payload.model_dump(mode="json"),
        )

    raise ValidationError(
        f"Capability '{capability_id}' has no deterministic executor",
        code="capability_not_executable",
    )
