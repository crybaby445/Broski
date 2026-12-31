"""Deterministic workflow presets over the shared capability services."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from broski.agents.capability_executor import execute_capability
from broski.agents.providers.base import LLMProvider
from broski.core.config import Settings
from broski.core.errors import BroskiError, NotFoundError
from broski.domain.audit import record_audit_event


@dataclass(frozen=True)
class PresetStep:
    capability_id: str
    parameters: dict[str, Any] = field(default_factory=dict)
    optional: bool = False


@dataclass(frozen=True)
class WorkflowPreset:
    id: str
    description: str
    steps: tuple[PresetStep, ...]


class WorkflowStepResult(BaseModel):
    capability_id: str
    status: str
    handoff: dict[str, Any] | None = None
    summary: str = ""
    error_code: str | None = None


class WorkflowPresetResult(BaseModel):
    preset_id: str
    project_id: str
    status: str = "completed"
    steps: list[WorkflowStepResult] = Field(default_factory=list)
    executed_count: int = 0
    skipped_count: int = 0


WORKFLOW_PRESETS: dict[str, WorkflowPreset] = {
    "standard_assessment": WorkflowPreset(
        id="standard_assessment",
        description=(
            "Linear fallback assessment prep: recon analysis, optional research, "
            "optional validation, optional findings/risk analysis, evidence review, "
            "and draft report."
        ),
        steps=(
            PresetStep("recon_analysis"),
            PresetStep("research_intelligence", optional=True),
            PresetStep("validation_evidence", optional=True),
            PresetStep("analysis_findings", optional=True),
            PresetStep("evidence_review"),
            PresetStep("reporting_draft"),
        ),
    ),
    "recon_research": WorkflowPreset(
        id="recon_research",
        description="Recon analysis followed by research intelligence.",
        steps=(
            PresetStep("recon_analysis"),
            PresetStep("research_intelligence"),
        ),
    ),
    "recon_research_recon": WorkflowPreset(
        id="recon_research_recon",
        description="Non-linear sequence returning to recon after research.",
        steps=(
            PresetStep("recon_analysis"),
            PresetStep("research_intelligence", optional=True),
            PresetStep("recon_analysis"),
        ),
    ),
    "research_repeat": WorkflowPreset(
        id="research_repeat",
        description="Repeated research intelligence pass over the same dossier.",
        steps=(
            PresetStep("research_intelligence"),
            PresetStep("research_intelligence"),
        ),
    ),
    "analysis_report": WorkflowPreset(
        id="analysis_report",
        description="Legacy analysis-to-draft-report fallback preset.",
        steps=(
            PresetStep("analysis_findings", optional=True),
            PresetStep("evidence_review"),
            PresetStep("reporting_draft"),
        ),
    ),
    "recon_report": WorkflowPreset(
        id="recon_report",
        description="Recon followed directly by draft reporting without validation.",
        steps=(
            PresetStep("recon_analysis"),
            PresetStep("reporting_draft"),
        ),
    ),
    "exploitation_review": WorkflowPreset(
        id="exploitation_review",
        description="Confirmed-only exploitation sweep (hard validation precondition).",
        steps=(PresetStep("exploitation_sweep"),),
    ),
    "autonomous_lab_command": WorkflowPreset(
        id="autonomous_lab_command",
        description=(
            "LAB ONLY: execute an explicitly supplied command in a disposable sandbox "
            "when the latest assessment enables lab_allow_llm_poc."
        ),
        steps=(PresetStep("autonomous_lab_command"),),
    ),
}

PLAN_TASK_CAPABILITIES: dict[str, str] = {
    "analysis_recon": "recon_analysis",
    "analysis_vuln": "analysis_findings",
    "analysis_evidence": "evidence_review",
    "analysis_risk": "analysis_findings",
    "recon_intake": "recon_analysis",
    "recon_dns": "recon_analysis",
    "recon_web": "recon_analysis",
    "recon_ports": "recon_analysis",
    "recon_content": "recon_analysis",
    "recon_correlate": "recon_analysis",
    "recon_plan": "recon_analysis",
    "recon_validate": "recon_analysis",
    "recon_suite": "recon_analysis",
    "recon_loop": "recon_active",
    "research_intake": "research_intelligence",
    "research_vuln": "research_intelligence",
    "research_exposure": "research_intelligence",
    "research_exploit": "research_intelligence",
    "research_correlate": "research_intelligence",
    "research_validate": "research_intelligence",
    "research_suite": "research_intelligence",
    "validation_intake": "validation_evidence",
    "validation_evidence": "validation_evidence",
    "validation_precondition": "validation_evidence",
    "validation_qa": "validation_evidence",
    "validation_strategy": "validation_evidence",
    "validation_suite": "validation_evidence",
    "exploitation_suite": "exploitation_sweep",
    "lab_command": "autonomous_lab_command",
    "report_generate": "reporting_draft",
}


def list_workflow_presets() -> list[WorkflowPreset]:
    return [WORKFLOW_PRESETS[key] for key in sorted(WORKFLOW_PRESETS)]


def get_workflow_preset(preset_id: str) -> WorkflowPreset:
    preset = WORKFLOW_PRESETS.get(preset_id)
    if preset is None:
        raise NotFoundError(
            f"Workflow preset '{preset_id}' not found",
            code="workflow_preset_not_found",
        )
    return preset


def run_workflow_preset(
    db: Session,
    *,
    settings: Settings,
    project_id: str,
    preset_id: str,
    actor_id: str,
    capability_parameters: dict[str, dict[str, Any]] | None = None,
    provider: LLMProvider | None = None,
) -> WorkflowPresetResult:
    preset = get_workflow_preset(preset_id)
    overrides = capability_parameters or {}
    record_audit_event(
        db,
        actor_id=actor_id,
        action="workflow.preset_started",
        entity_type="project",
        entity_id=project_id,
        project_id=project_id,
        details={
            "preset_id": preset.id,
            "capabilities": [step.capability_id for step in preset.steps],
        },
    )
    db.commit()
    results: list[WorkflowStepResult] = []
    executed = 0
    skipped = 0
    for step in preset.steps:
        parameters = dict(step.parameters)
        parameters.update(overrides.get(step.capability_id, {}))
        try:
            execution = execute_capability(
                db,
                settings=settings,
                project_id=project_id,
                capability_id=step.capability_id,
                actor_id=actor_id,
                parameters=parameters,
                provider=provider,
            )
        except BroskiError as exc:
            if exc.code == "capability_precondition_failed" and step.optional:
                results.append(
                    WorkflowStepResult(
                        capability_id=step.capability_id,
                        status="skipped",
                        summary=exc.message,
                        error_code=exc.code,
                    )
                )
                skipped += 1
                continue
            results.append(
                WorkflowStepResult(
                    capability_id=step.capability_id,
                    status="failed",
                    summary=exc.message,
                    error_code=exc.code,
                )
            )
            record_audit_event(
                db,
                actor_id=actor_id,
                action="workflow.preset_failed",
                entity_type="project",
                entity_id=project_id,
                project_id=project_id,
                details={
                    "preset_id": preset.id,
                    "failed_capability": step.capability_id,
                    "code": exc.code,
                    "message": exc.message,
                },
            )
            db.commit()
            raise
        handoff_dict = execution.handoff.model_dump(mode="json")
        results.append(
            WorkflowStepResult(
                capability_id=step.capability_id,
                status=execution.status,
                handoff=handoff_dict,
                summary=str(getattr(execution.handoff, "summary", "")),
            )
        )
        executed += 1
    result = WorkflowPresetResult(
        preset_id=preset.id,
        project_id=project_id,
        status="completed",
        steps=results,
        executed_count=executed,
        skipped_count=skipped,
    )
    record_audit_event(
        db,
        actor_id=actor_id,
        action="workflow.preset_completed",
        entity_type="project",
        entity_id=project_id,
        project_id=project_id,
        details={
            "preset_id": preset.id,
            "executed_count": executed,
            "skipped_count": skipped,
        },
    )
    db.commit()
    return result
