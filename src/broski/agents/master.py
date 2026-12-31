"""Master assessment orchestrator: persistent plan/task graph with bounded subagents."""

from __future__ import annotations

import contextlib
import json
import os
import re
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from pydantic import ValidationError as PydanticValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from broski.agents.base import AgentContext, AgentOutcome
from broski.agents.json_utils import extract_json
from broski.agents.loop import resume_recon_loop, run_recon_loop
from broski.agents.prompts import PLAN_PLANNER_SYSTEM_PROMPT
from broski.agents.providers import build_provider
from broski.agents.providers.base import LLMMessage, LLMProvider
from broski.agents.recon_specialists import run_recon_analysis_suite
from broski.agents.registry import AGENT_REGISTRY
from broski.agents.research_specialists import run_research_analysis_suite
from broski.agents.results import TaskResult
from broski.agents.runtime import (
    build_agent_limits,
    resume_agent_session,
    run_agent_loop,
)
from broski.agents.skills import Skill, build_system_prompt, get_skill
from broski.agents.validation_specialists import run_validation_analysis_suite
from broski.core.config import Settings
from broski.core.errors import BroskiError, ValidationError
from broski.db.models import (
    AgentRun,
    Assessment,
    AssessmentPlan,
    AssessmentProject,
    Evidence,
    LoopRun,
    PlanTask,
    Report,
    utcnow,
)
from broski.domain import agent_campaigns as agent_campaigns_service
from broski.domain import exploitation as exploitation_service
from broski.domain import findings as findings_service
from broski.domain import inventory as inventory_service
from broski.domain import jobs as job_service
from broski.domain import loops as loops_service
from broski.domain import plans as plans_service
from broski.domain import projects as project_service
from broski.domain import recon as recon_service
from broski.domain import reports as reports_service
from broski.domain import research as research_service
from broski.domain import validation as validation_service
from broski.domain.assessments import (
    assessment_context_for,
    effective_project,
)
from broski.domain.audit import record_audit_event
from broski.domain.llm_budget import (
    AssessmentBudgetProvider,
    AssessmentLLMBudget,
    LLMBudgetLedger,
    resolve_assessment_llm_budget,
)

MAX_PLAN_TASKS = 12
DEFAULT_PLAN_TASKS = 8
ANALYSIS_TASK_TYPES = (
    "analysis_recon",
    "analysis_vuln",
    "analysis_evidence",
    "analysis_risk",
)
RECON_AGENT_TASK_TYPES = (
    "recon_intake",
    "recon_dns",
    "recon_web",
    "recon_ports",
    "recon_content",
    "recon_correlate",
    "recon_plan",
    "recon_validate",
)
RECON_SUITE_TASK_TYPES = ("recon_suite",)
RESEARCH_AGENT_TASK_TYPES = (
    "research_intake",
    "research_vuln",
    "research_exposure",
    "research_exploit",
    "research_correlate",
    "research_validate",
)
RESEARCH_SUITE_TASK_TYPES = ("research_suite",)
VALIDATION_AGENT_TASK_TYPES = (
    "validation_intake",
    "validation_evidence",
    "validation_precondition",
    "validation_qa",
    "validation_strategy",
)
VALIDATION_SUITE_TASK_TYPES = ("validation_suite",)
PASSIVE_AGENT_TASK_TYPES = (
    ANALYSIS_TASK_TYPES
    + RECON_AGENT_TASK_TYPES
    + RECON_SUITE_TASK_TYPES
    + RESEARCH_AGENT_TASK_TYPES
    + RESEARCH_SUITE_TASK_TYPES
    + VALIDATION_AGENT_TASK_TYPES
    + VALIDATION_SUITE_TASK_TYPES
)
TASK_SPECS: dict[str, dict[str, Any]] = {
    spec.task_type: spec.to_task_spec() for spec in AGENT_REGISTRY.capabilities()
}


def list_plan_task_types() -> list[dict[str, Any]]:
    return [dict(spec) for spec in TASK_SPECS.values()]


def validate_plan_task(task_type: str, parameters: Any) -> dict[str, Any]:
    if not isinstance(task_type, str) or task_type not in TASK_SPECS:
        raise ValidationError(
            f"Unsupported plan task type '{task_type}'",
            code="invalid_plan_task",
        )
    if not isinstance(parameters, dict):
        raise ValidationError("Plan task parameters must be an object", code="invalid_plan_task")
    if task_type in PASSIVE_AGENT_TASK_TYPES:
        if parameters:
            raise ValidationError(
                f"Task '{task_type}' does not accept parameters",
                code="invalid_plan_task",
            )
        return {}
    if task_type == "recon_loop":
        unknown = set(parameters) - {"max_iterations"}
        if unknown:
            raise ValidationError(
                f"Unknown recon_loop parameters: {sorted(unknown)}",
                code="invalid_plan_task",
            )
        max_iterations = parameters.get("max_iterations", 3)
        if (
            isinstance(max_iterations, bool)
            or not isinstance(max_iterations, int)
            or not 1 <= max_iterations <= 10
        ):
            raise ValidationError(
                "max_iterations must be an integer between 1 and 10",
                code="invalid_plan_task",
            )
        return {"max_iterations": max_iterations}
    if task_type == "lab_command":
        allowed = {"target", "port", "protocol", "command", "timeout_seconds"}
        unknown = set(parameters) - allowed
        if unknown:
            raise ValidationError(
                f"Unknown lab_command parameters: {sorted(unknown)}",
                code="invalid_plan_task",
            )
        target = parameters.get("target")
        if not isinstance(target, str) or not target.strip() or len(target.strip()) > 512:
            raise ValidationError(
                "lab_command requires target between 1 and 512 characters",
                code="invalid_plan_task",
            )
        command = parameters.get("command")
        if not isinstance(command, str) or not command.strip() or len(command.strip()) > 8000:
            raise ValidationError(
                "lab_command requires command between 1 and 8000 characters",
                code="invalid_plan_task",
            )
        lab_params: dict[str, Any] = {
            "target": target.strip(),
            "command": command.strip(),
        }
        if "port" in parameters:
            port = parameters["port"]
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise ValidationError(
                    "lab_command port must be an integer between 1 and 65535",
                    code="invalid_plan_task",
                )
            lab_params["port"] = port
        if "protocol" in parameters:
            protocol = parameters["protocol"]
            if protocol not in ("tcp", "udp"):
                raise ValidationError(
                    "lab_command protocol must be tcp or udp",
                    code="invalid_plan_task",
                )
            lab_params["protocol"] = protocol
        if "timeout_seconds" in parameters:
            timeout = parameters["timeout_seconds"]
            if (
                isinstance(timeout, bool)
                or not isinstance(timeout, int | float)
                or not 1 <= float(timeout) <= 300
            ):
                raise ValidationError(
                    "lab_command timeout_seconds must be between 1 and 300",
                    code="invalid_plan_task",
                )
            lab_params["timeout_seconds"] = float(timeout)
        return lab_params
    if task_type == "exploitation_suite":
        if parameters:
            raise ValidationError(
                "Task 'exploitation_suite' does not accept parameters",
                code="invalid_plan_task",
            )
        return {}
    if task_type == "agent_loop":
        allowed = {
            "goal",
            "agent_id",
            "max_turns",
            "max_tool_calls",
            "max_tokens",
            "max_cost_micros",
            "max_runtime_seconds",
            "no_progress_threshold",
            "no_progress_action",
        }
        unknown = set(parameters) - allowed
        if unknown:
            raise ValidationError(
                f"Unknown agent_loop parameters: {sorted(unknown)}",
                code="invalid_plan_task",
            )
        goal = parameters.get("goal")
        if not isinstance(goal, str) or not goal.strip() or len(goal.strip()) > 4000:
            raise ValidationError(
                "agent_loop requires goal between 1 and 4000 characters",
                code="invalid_plan_task",
            )
        agent_id = parameters.get("agent_id", "bounded_agent")
        if (
            not isinstance(agent_id, str)
            or re.fullmatch(r"^[a-z][a-z0-9_]{0,63}$", agent_id) is None
            or AGENT_REGISTRY.get_definition(agent_id) is None
        ):
            raise ValidationError(
                f"Unknown agent_loop agent_id '{agent_id}'",
                code="invalid_plan_task",
            )
        normalized: dict[str, Any] = {"goal": goal.strip(), "agent_id": agent_id}
        for field_name in ("max_turns", "max_tool_calls", "max_cost_micros"):
            if field_name in parameters:
                value = parameters[field_name]
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    raise ValidationError(
                        f"{field_name} must be a non-negative integer",
                        code="invalid_plan_task",
                    )
                if field_name in ("max_turns", "max_tool_calls") and value > 100:
                    raise ValidationError(
                        f"{field_name} must be between 0 and 100",
                        code="invalid_plan_task",
                    )
                normalized[field_name] = value
        for field_name in ("max_tokens", "max_runtime_seconds"):
            if field_name in parameters:
                value = parameters[field_name]
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    raise ValidationError(
                        f"{field_name} must be a non-negative integer",
                        code="invalid_plan_task",
                    )
                normalized[field_name] = value
        if "no_progress_threshold" in parameters:
            threshold = parameters["no_progress_threshold"]
            if (
                isinstance(threshold, bool)
                or not isinstance(threshold, int)
                or not 1 <= threshold <= 20
            ):
                raise ValidationError(
                    "no_progress_threshold must be an integer between 1 and 20",
                    code="invalid_plan_task",
                )
            normalized["no_progress_threshold"] = threshold
        if "no_progress_action" in parameters:
            action = parameters["no_progress_action"]
            if action not in ("terminate", "pause"):
                raise ValidationError(
                    "no_progress_action must be 'terminate' or 'pause'",
                    code="invalid_plan_task",
                )
            normalized["no_progress_action"] = action
        return normalized
    unknown = set(parameters) - {"report_type"}
    if unknown:
        raise ValidationError(
            f"Unknown report_generate parameters: {sorted(unknown)}",
            code="invalid_plan_task",
        )
    report_type = parameters.get("report_type", "technical")
    if not isinstance(report_type, str) or report_type not in reports_service.REPORT_TYPES:
        raise ValidationError(
            f"report_type must be one of {list(reports_service.REPORT_TYPES)}",
            code="invalid_plan_task",
        )
    return {"report_type": report_type}


def _default_tasks(
    allow_recon_loop: bool,
    max_tasks: int,
    *,
    autonomous: bool = False,
    skip_validation: bool = False,
) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    if allow_recon_loop:
        tasks.append({"task_type": "recon_loop", "parameters": {"max_iterations": 8}})
    if autonomous:
        tasks.append({"task_type": "recon_suite", "parameters": {}})
        tasks.append({"task_type": "research_suite", "parameters": {}})
        if not skip_validation:
            tasks.append({"task_type": "validation_suite", "parameters": {}})
        if allow_recon_loop or skip_validation:
            tasks.append({"task_type": "exploitation_suite", "parameters": {}})
        tasks.extend(
            [
                {"task_type": "analysis_vuln", "parameters": {}},
                {"task_type": "analysis_evidence", "parameters": {}},
                {"task_type": "analysis_risk", "parameters": {}},
                {
                    "task_type": "report_generate",
                    "parameters": {"report_type": "technical"},
                },
            ]
        )
        if len(tasks) <= max_tasks:
            return tasks
        selected = tasks[:max_tasks]
        if max_tasks >= 1:
            selected[-1] = {
                "task_type": "report_generate",
                "parameters": {"report_type": "technical"},
            }
        return selected
    tasks.extend(
        [
            {"task_type": "analysis_recon", "parameters": {}},
            {"task_type": "analysis_vuln", "parameters": {}},
            {"task_type": "analysis_evidence", "parameters": {}},
            {"task_type": "analysis_risk", "parameters": {}},
            {"task_type": "report_generate", "parameters": {"report_type": "technical"}},
        ]
    )
    return tasks[:max_tasks]


def _phase_for_task_type(task_type: str) -> str:
    if task_type in ("recon_suite", "recon_loop") or task_type.startswith("recon_"):
        return "recon"
    if task_type.startswith("research_"):
        return "research"
    if task_type.startswith("validation_"):
        return "validation"
    if task_type in ANALYSIS_TASK_TYPES or task_type == "agent_loop":
        return "analysis"
    if task_type in ("exploitation_suite", "lab_command"):
        return "exploitation"
    if task_type == "report_generate":
        return "report"
    return "other"


def _budget_provider_for_task(
    provider: LLMProvider | None,
    ledger: LLMBudgetLedger,
    task_type: str,
) -> LLMProvider | None:
    if provider is None:
        return None
    return AssessmentBudgetProvider(provider, ledger, phase=_phase_for_task_type(task_type))


def _prune_redundant_suite_agent_tasks(
    tasks: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    drop_types: set[str] = set()
    types = {item["task_type"] for item in tasks}
    if "recon_suite" in types:
        drop_types.update(RECON_AGENT_TASK_TYPES)
    if "research_suite" in types:
        drop_types.update(RESEARCH_AGENT_TASK_TYPES)
    if "validation_suite" in types:
        drop_types.update(VALIDATION_AGENT_TASK_TYPES)
    if not drop_types or not any(item["task_type"] in drop_types for item in tasks):
        return tasks
    deps_by_index: dict[int, list[int]] = {}
    dropped: set[int] = set()
    for index, item in enumerate(tasks, start=1):
        raw_deps = item.get("depends_on_indexes")
        deps_by_index[index] = list(raw_deps) if isinstance(raw_deps, list) else []
        if item["task_type"] in drop_types:
            dropped.add(index)
    old_to_new: dict[int, int] = {}
    resolved: dict[int, list[int]] = {}

    def resolve(index: int) -> list[int]:
        if index in resolved:
            return resolved[index]
        if index in dropped:
            result: list[int] = []
            for dependency in deps_by_index.get(index, []):
                for mapped in resolve(dependency):
                    if mapped not in result:
                        result.append(mapped)
            resolved[index] = result
            return result
        mapped_index = old_to_new.get(index)
        result = [mapped_index] if mapped_index is not None else []
        resolved[index] = result
        return result

    kept: list[dict[str, Any]] = []
    for index, item in enumerate(tasks, start=1):
        if index in dropped:
            continue
        new_deps: list[int] | None = None
        if item.get("depends_on_indexes") is not None:
            merged: list[int] = []
            for dependency in deps_by_index[index]:
                for mapped in resolve(dependency):
                    if mapped not in merged:
                        merged.append(mapped)
            new_deps = merged
        new_item = {**item, "depends_on_indexes": new_deps}
        kept.append(new_item)
        old_to_new[index] = len(kept)
    return kept


def _normalize_planned_tasks(
    raw_tasks: Any, *, max_tasks: int, allow_recon_loop: bool
) -> list[dict[str, Any]]:
    if not isinstance(raw_tasks, list) or not raw_tasks:
        raise ValidationError(
            "Planner response must contain a non-empty tasks list",
            code="invalid_plan_planner",
        )
    if len(raw_tasks) > max_tasks:
        raise ValidationError(
            f"Planner returned {len(raw_tasks)} tasks, exceeding max_tasks={max_tasks}",
            code="invalid_plan_planner",
        )
    normalized: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    allowed_keys = {"task_type", "parameters", "depends_on"}
    for index, item in enumerate(raw_tasks, start=1):
        if not isinstance(item, dict):
            raise ValidationError(
                "Each planned task must be an object", code="invalid_plan_planner"
            )
        unknown_keys = set(item) - allowed_keys
        if unknown_keys:
            raise ValidationError(
                f"Unknown keys in planned task {index}: {sorted(unknown_keys)}",
                code="invalid_plan_planner",
            )
        task_type = item.get("task_type")
        parameters = item.get("parameters")
        if parameters is None:
            parameters = {}
        if not isinstance(task_type, str):
            raise ValidationError("Planned task is missing task_type", code="invalid_plan_planner")
        if task_type == "recon_loop" and not allow_recon_loop:
            raise ValidationError(
                "recon_loop task is not allowed unless allow_recon_loop is true",
                code="invalid_plan_planner",
            )
        depends_on_indexes: list[int] | None = None
        if "depends_on" in item:
            raw_dependencies = item.get("depends_on")
            if not isinstance(raw_dependencies, list):
                raise ValidationError(
                    "depends_on must be a list of earlier 1-based task indexes",
                    code="invalid_plan_planner",
                )
            parsed_dependencies: list[int] = []
            for dependency in raw_dependencies:
                if (
                    isinstance(dependency, bool)
                    or not isinstance(dependency, int)
                    or not 1 <= dependency < index
                ):
                    raise ValidationError(
                        f"depends_on for task {index} must reference earlier 1-based task indexes",
                        code="invalid_plan_planner",
                    )
                if dependency not in parsed_dependencies:
                    parsed_dependencies.append(dependency)
            depends_on_indexes = parsed_dependencies
        normalized_parameters = validate_plan_task(task_type, parameters)
        key = (task_type, json.dumps(normalized_parameters, sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        normalized.append(
            {
                "task_type": task_type,
                "parameters": normalized_parameters,
                "depends_on_indexes": depends_on_indexes,
            }
        )
    normalized = _prune_redundant_suite_agent_tasks(normalized)
    if not normalized:
        raise ValidationError("Planner returned no usable tasks", code="invalid_plan_planner")
    return normalized


def _accumulate_usage(target: dict[str, Any], usage: dict[str, Any]) -> None:
    for key, value in usage.items():
        if isinstance(value, int) and not isinstance(value, bool):
            current = target.get(key)
            target[key] = (current if isinstance(current, int) else 0) + value


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _build_plan_preflight(
    project: AssessmentProject,
    *,
    allow_recon_loop: bool,
    use_snapshot: bool = True,
) -> dict[str, Any]:
    if use_snapshot:
        project = effective_project(project)  # type: ignore[assignment]
    now = utcnow()
    authorization = project.authorization
    authorization_present = authorization is not None
    scope_rules = list(project.scope_rules or [])
    allow_rules = [rule for rule in scope_rules if rule.action == "allow"]
    issues: list[str] = []
    if not authorization_present:
        issues.append("missing_authorization")
    if not allow_rules:
        issues.append("no_scope_rules")
    active_allowed = authorization_present and bool(allow_rules)
    preflight: dict[str, Any] = {
        "checked_at": now.isoformat(),
        "passive_only": not allow_recon_loop,
        "active_required": bool(allow_recon_loop),
        "authorization_present": authorization_present,
        "authorized_targets": (
            list(authorization.authorized_targets) if authorization is not None else []
        ),
        "scope_rule_count": len(scope_rules),
        "allow_scope_rule_count": len(allow_rules),
        "active_allowed": active_allowed,
        "issues": issues,
        "passed": active_allowed if allow_recon_loop else True,
        "note": (
            "Active tasks require valid authorization and at least one allow scope rule; "
            "gateway execution rechecks scope and authorization."
            if allow_recon_loop
            else "Passive analysis/report-only plan; no active scope required. "
            "Active execution still requires a separate preflight and gateway checks."
        ),
    }
    return preflight


def _revalidate_plan_preflight(session: Session, plan: AssessmentPlan) -> dict[str, Any]:
    project = project_service.get_project(session, plan.project_id)
    has_active_task = any(
        bool((TASK_SPECS.get(task.task_type) or {}).get("execution_class") == "active")
        for task in plan.tasks
    )
    requires_active = bool(plan.allow_recon_loop or has_active_task)
    preflight = _build_plan_preflight(project, allow_recon_loop=requires_active, use_snapshot=False)
    preflight["active_required"] = requires_active
    preflight["passed"] = bool(preflight.get("active_allowed")) if requires_active else True
    return preflight


def _runtime_preflight_reason(preflight: dict[str, Any]) -> str | None:
    if not preflight.get("active_required") or preflight.get("passed"):
        return None
    issues = preflight.get("issues") or []
    auth_issues = {"missing_authorization"}
    if any(issue in auth_issues for issue in issues):
        return "plan_authorization_invalid"
    return "plan_scope_invalid"


DECISION_ACTION_BY_OUTCOME: dict[str, str] = {
    "complete": "COMPLETE",
    "replan": "REPLAN",
    "await_approval": "REVIEW",
    "await_review": "REVIEW",
    "blocked": "STOP",
    "failed": "FAIL",
    "cancelled": "CANCEL",
}


def _decision_action(outcome: str) -> str:
    return DECISION_ACTION_BY_OUTCOME.get(outcome, outcome.upper())


def _validate_task_result(result: Any) -> dict[str, Any]:
    try:
        return TaskResult.model_validate(result).model_dump()
    except PydanticValidationError as exc:
        return {
            "status": "failed",
            "output_summary": {},
            "error": f"invalid_task_result: {exc}"[:2000],
            "retryable": False,
        }


def _task_counts(tasks: list[PlanTask]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for task in tasks:
        counts[task.status] = counts.get(task.status, 0) + 1
    return counts


def _observe_plan(session: Session, plan: AssessmentPlan) -> dict[str, Any]:
    tasks = list(plan.tasks)
    completed_types = {task.task_type for task in tasks if task.status == "completed"}
    findings = findings_service.list_findings(session, project_id=plan.project_id)
    unassessed = sum(1 for finding in findings if finding.risk_assessment is None)
    unvalidated = sum(
        1 for finding in findings if finding.validation_status in ("unverified", "needs_review")
    )
    evidence_count = int(
        session.scalar(
            select(func.count()).select_from(Evidence).where(Evidence.project_id == plan.project_id)
        )
        or 0
    )
    report_count = int(
        session.scalar(
            select(func.count()).select_from(Report).where(Report.project_id == plan.project_id)
        )
        or 0
    )
    assets = inventory_service.list_assets(session, project_id=plan.project_id)
    services = inventory_service.list_services(session, project_id=plan.project_id)
    gaps: list[dict[str, Any]] = []
    if findings and "analysis_vuln" not in completed_types:
        gaps.append(
            {
                "code": "untriaged_findings",
                "count": len(findings),
                "suggested_task": "analysis_vuln",
                "parameters": {},
            }
        )
    if findings and unvalidated and "analysis_evidence" not in completed_types:
        gaps.append(
            {
                "code": "unvalidated_findings",
                "count": unvalidated,
                "suggested_task": "analysis_evidence",
                "parameters": {},
            }
        )
    if findings and unassessed and "analysis_risk" not in completed_types:
        gaps.append(
            {
                "code": "unassessed_findings",
                "count": unassessed,
                "suggested_task": "analysis_risk",
                "parameters": {},
            }
        )
    if (
        plan.allow_recon_loop
        and bool(plan.preflight.get("active_allowed"))
        and not assets
        and not services
        and "recon_loop" not in completed_types
    ):
        gaps.append(
            {
                "code": "missing_recon",
                "count": 0,
                "suggested_task": "recon_loop",
                "parameters": {"max_iterations": 3},
            }
        )
    report_task_completed = "report_generate" in completed_types
    if not report_task_completed:
        gaps.append(
            {
                "code": "missing_report",
                "count": 0,
                "suggested_task": "report_generate",
                "parameters": {"report_type": "technical"},
            }
        )
    observation: dict[str, Any] = {
        "observed_at": utcnow().isoformat(),
        "tasks": {
            "total": len(tasks),
            "by_status": _task_counts(tasks),
            "completed_types": sorted(completed_types),
        },
        "findings": len(findings),
        "findings_unassessed": unassessed,
        "findings_unvalidated": unvalidated,
        "evidence": evidence_count,
        "reports": report_count,
        "assets": len(assets),
        "services": len(services),
        "report_generated": report_task_completed,
        "gaps": gaps,
    }
    return observation


def _set_decision(
    session: Session,
    plan: AssessmentPlan,
    *,
    actor_id: str,
    outcome: str,
    reason: str,
    observation: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
    audit: bool = True,
) -> dict[str, Any]:
    now = utcnow()
    decision: dict[str, Any] = {
        "outcome": outcome,
        "action": _decision_action(outcome),
        "reason": reason,
        "decided_at": now.isoformat(),
        "cycle": plan.cycle_count,
        "replan_count": plan.replan_count,
        "limits": {
            "max_tasks": plan.max_tasks,
            "max_cycles": plan.max_cycles,
            "max_replans": plan.max_replans,
            "deadline_at": plan.deadline_at.isoformat() if plan.deadline_at else None,
        },
        "report_generated": (
            bool(observation.get("report_generated"))
            if observation is not None
            else bool(plan.last_decision.get("report_generated", False))
        ),
        "report_missing": (
            not bool(observation.get("report_generated"))
            if observation is not None
            else bool(plan.last_decision.get("report_missing", False))
        ),
        "warnings": [],
    }
    if observation is not None:
        decision["observation"] = observation
        decision["gaps"] = [
            gap.get("code") for gap in observation.get("gaps", []) if isinstance(gap, dict)
        ]
    if extra:
        decision.update(extra)
    observation_counts: dict[str, Any] | None = None
    if observation is not None:
        observation_counts = {
            "findings": observation.get("findings", 0),
            "evidence": observation.get("evidence", 0),
            "reports": observation.get("reports", 0),
            "assets": observation.get("assets", 0),
            "services": observation.get("services", 0),
            "tasks_total": (observation.get("tasks") or {}).get("total", 0),
            "gaps": decision.get("gaps", []),
        }
    history_entry = {
        "outcome": outcome,
        "action": decision["action"],
        "reason": reason,
        "decided_at": decision["decided_at"],
        "cycle": decision["cycle"],
        "replan_count": decision["replan_count"],
        "gaps": decision.get("gaps", []),
        "report_generated": decision["report_generated"],
        "report_missing": decision["report_missing"],
        "warnings": decision.get("warnings", []),
        "added_task_ids": decision.get("added_task_ids", []),
        "observation": observation_counts,
    }
    history = list(plan.decision_history or [])
    history.append(history_entry)
    plan.decision_history = history[-20:]
    plan.last_decision = decision
    plan.updated_at = now
    session.flush()
    plans_service.record_checkpoint(
        session,
        plan=plan,
        node="decision",
        state={
            "outcome": outcome,
            "action": decision["action"],
            "reason": reason,
            "gaps": decision.get("gaps", []),
            "report_generated": decision["report_generated"],
            "report_missing": decision["report_missing"],
            "warnings": decision.get("warnings", []),
            "added_task_ids": decision.get("added_task_ids", []),
        },
    )
    if audit:
        record_audit_event(
            session,
            actor_id=actor_id,
            action="plan.decided",
            entity_type="plan",
            entity_id=plan.id,
            project_id=plan.project_id,
            details={
                "outcome": outcome,
                "action": decision["action"],
                "reason": reason,
                "cycle": plan.cycle_count,
                "replan_count": plan.replan_count,
                "gaps": decision.get("gaps", []),
                "report_generated": decision["report_generated"],
                "report_missing": decision["report_missing"],
                "warnings": decision.get("warnings", []),
                "added_task_ids": decision.get("added_task_ids", []),
                "observation": observation_counts,
            },
        )
    return decision


def _replan_task_suggestions(
    plan: AssessmentPlan, observation: dict[str, Any], *, available_slots: int
) -> list[dict[str, Any]]:
    existing_keys = {
        (task.task_type, json.dumps(task.parameters or {}, sort_keys=True)) for task in plan.tasks
    }
    active_allowed = bool(plan.preflight.get("active_allowed"))
    suggestions: list[dict[str, Any]] = []
    for gap in observation.get("gaps", []):
        if not isinstance(gap, dict):
            continue
        task_type = gap.get("suggested_task")
        parameters = gap.get("parameters")
        if not isinstance(task_type, str) or not isinstance(parameters, dict):
            continue
        if task_type == "recon_loop" and not active_allowed:
            continue
        try:
            normalized = validate_plan_task(task_type, parameters)
        except ValidationError:
            continue
        key = (task_type, json.dumps(normalized, sort_keys=True))
        if key in existing_keys:
            continue
        existing_keys.add(key)
        suggestions.append(
            {"task_type": task_type, "parameters": normalized, "reason": gap.get("code")}
        )
        if len(suggestions) >= available_slots:
            break
    return suggestions


def _request_replan_tasks(
    session: Session,
    plan: AssessmentPlan,
    observation: dict[str, Any],
    *,
    settings: Settings,
    budgeted: LLMProvider | None,
    llm_errors: list[str],
) -> tuple[list[dict[str, Any]], str]:
    available_slots = plan.max_tasks - len(plan.tasks)
    if available_slots <= 0:
        return [], "none"
    deterministic = _replan_task_suggestions(plan, observation, available_slots=available_slots)
    if budgeted is not None:
        existing_tasks = [
            {
                "order_index": task.order_index,
                "task_type": task.task_type,
                "parameters": task.parameters,
                "status": task.status,
            }
            for task in sorted(plan.tasks, key=lambda item: item.order_index)
        ]
        payload = {
            "mode": "replan",
            "orchestration_mode": plan.orchestration_mode,
            "objective": plan.objective,
            "project_snapshot": _project_snapshot(
                session, project_service.get_project(session, plan.project_id)
            ),
            "recon": recon_service.recon_planning_context(
                session, project_service.get_project(session, plan.project_id)
            ),
            "preflight": plan.preflight,
            "observation": observation,
            "gaps": observation.get("gaps", []),
            "existing_tasks": existing_tasks,
            "max_new_tasks": available_slots,
            "allow_recon_loop": plan.allow_recon_loop,
            "allowed_task_types": list_plan_task_types(),
            "instructions": (
                "Propose only new follow-up tasks for the remaining allowed slots; "
                "do not duplicate existing tasks, expand scope, or request approvals."
            ),
        }
        try:
            response = budgeted.chat(
                [
                    LLMMessage(
                        role="user",
                        content=json.dumps(payload, sort_keys=True, default=str),
                    )
                ],
                system=PLAN_PLANNER_SYSTEM_PROMPT,
                max_tokens=settings.llm.max_tokens,
            )
            parsed = extract_json(response.text)
            raw_tasks = parsed.get("tasks") if isinstance(parsed, dict) else None
            normalized = _normalize_planned_tasks(
                raw_tasks,
                max_tasks=available_slots,
                allow_recon_loop=plan.allow_recon_loop,
            )
        except ValidationError as exc:
            llm_errors.append(f"replan rejected: {exc.message}")
        except Exception as exc:
            llm_errors.append(f"replan: {type(exc).__name__}: {exc}")
        else:
            existing_keys = {
                (task.task_type, json.dumps(task.parameters or {}, sort_keys=True))
                for task in plan.tasks
            }
            active_allowed = bool(plan.preflight.get("active_allowed"))
            planned: list[dict[str, Any]] = []
            for item in normalized:
                task_type = item["task_type"]
                parameters = item["parameters"]
                if task_type == "recon_loop" and not active_allowed:
                    continue
                key = (task_type, json.dumps(parameters, sort_keys=True))
                if key in existing_keys:
                    continue
                existing_keys.add(key)
                planned.append(
                    {
                        "task_type": task_type,
                        "parameters": parameters,
                        "depends_on_indexes": item.get("depends_on_indexes"),
                    }
                )
                if len(planned) >= available_slots:
                    break
            if planned:
                return planned, "llm"
    if deterministic:
        return deterministic, "deterministic"
    return [], "none"


def _append_replan_tasks(
    session: Session,
    plan: AssessmentPlan,
    observation: dict[str, Any],
    *,
    settings: Settings,
    budgeted: LLMProvider | None,
    actor_id: str,
    llm_errors: list[str],
) -> tuple[list[PlanTask], str]:
    specs, mode = _request_replan_tasks(
        session,
        plan,
        observation,
        settings=settings,
        budgeted=budgeted,
        llm_errors=llm_errors,
    )
    if not specs:
        return [], "none"
    base_dependencies = [task.id for task in plan.tasks if task.status == "completed"]
    next_order_index = max((task.order_index for task in plan.tasks), default=0) + 1
    new_tasks: list[PlanTask] = []
    ids_by_index: dict[int, str] = {}
    for offset, item in enumerate(specs):
        depends_indexes = item.get("depends_on_indexes")
        if isinstance(depends_indexes, list) and depends_indexes:
            depends_on = [
                ids_by_index[index]
                for index in depends_indexes
                if isinstance(index, int) and index in ids_by_index
            ]
        else:
            depends_on = list(base_dependencies)
        task = plans_service.add_plan_task(
            session,
            plan=plan,
            order_index=next_order_index + offset,
            task_type=item["task_type"],
            parameters=item["parameters"],
            depends_on=depends_on,
            input_summary={
                "objective": plan.objective,
                "replan_cycle": plan.cycle_count + 1,
                "replan_mode": mode,
                "reason": item.get("reason", "observation_gaps"),
            },
        )
        ids_by_index[offset + 1] = task.id
        new_tasks.append(task)
    plan.replan_count += 1
    plan.cycle_count += 1
    plan.status = "running"
    plan.stop_reason = None
    plan.error = None
    plan.finished_at = None
    plan.updated_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="plan.replanned",
        entity_type="plan",
        entity_id=plan.id,
        project_id=plan.project_id,
        details={
            "plan_id": plan.id,
            "cycle": plan.cycle_count,
            "replan_count": plan.replan_count,
            "replan_mode": mode,
            "gaps": [
                gap.get("code") for gap in observation.get("gaps", []) if isinstance(gap, dict)
            ],
            "task_ids": [task.id for task in new_tasks],
        },
    )
    return new_tasks, mode


def _project_snapshot(session: Session, project: AssessmentProject) -> dict[str, Any]:
    project = effective_project(project)  # type: ignore[assignment]
    return {
        "project_id": project.id,
        "name": project.name,
        "status": project.status,
        "assets": len(inventory_service.list_assets(session, project_id=project.id)),
        "services": len(inventory_service.list_services(session, project_id=project.id)),
        "findings": len(findings_service.list_findings(session, project_id=project.id)),
        "jobs": len(job_service.list_jobs(session, project_id=project.id)),
        "loop_runs": len(loops_service.list_loop_runs(session, project_id=project.id)),
        "reports": len(reports_service.list_reports(session, project_id=project.id)),
        "research_items": len(research_service.list_research_items(session, project_id=project.id)),
        "validation_records": len(
            validation_service.list_validation_records(session, project_id=project.id)
        ),
        "has_authorization": project.authorization is not None,
        "exploitation_mode": project.exploitation_mode,
        "recon": recon_service.recon_planning_context(session, project),
        "research": research_service.research_planning_context(session, project),
        "validation": validation_service.validation_planning_context(session, project),
        "exploitation": exploitation_service.exploitation_planning_context(session, project),
    }


def _map_agent_session_status(session_status: str) -> str:
    if session_status == "completed":
        return "completed"
    if session_status == "cancelled":
        return "cancelled"
    if session_status == "failed":
        return "failed"
    if session_status in ("blocked", "terminated"):
        return "blocked"
    if session_status.startswith("waiting_"):
        return "awaiting_approval"
    return "blocked"


def _map_loop_status(loop_status: str) -> str:
    if loop_status in ("completed", "max_iterations"):
        return "completed"
    if loop_status == "awaiting_approval":
        return "awaiting_approval"
    if loop_status == "blocked":
        return "blocked"
    if loop_status == "cancelled":
        return "cancelled"
    return "failed"


def _loop_run_output(loop_run: LoopRun) -> dict[str, Any]:
    return {
        "loop_run_id": loop_run.id,
        "status": loop_run.status,
        "stop_reason": loop_run.stop_reason,
        "iterations": loop_run.iterations,
        "max_iterations": loop_run.max_iterations,
        "llm_used": loop_run.llm_used,
        "llm_calls": loop_run.llm_calls,
        "llm_total_tokens": loop_run.llm_total_tokens,
        "llm_errors": loop_run.llm_errors,
    }


def _mark_remaining_skipped(plan: AssessmentPlan) -> None:
    for task in plan.tasks:
        if task.status == "pending":
            task.status = "skipped"
            task.error = "Plan stopped before task execution"
            task.finished_at = utcnow()
            task.updated_at = utcnow()


def _settle_awaiting_task(
    session: Session,
    *,
    settings: Settings,
    plan: AssessmentPlan,
    task: PlanTask,
    actor_id: str,
    provider: LLMProvider | None,
) -> None:
    if task.task_type == "agent_loop":
        if not task.agent_session_id:
            task.status = "failed"
            task.error = "Awaiting agent_loop task has no linked agent session"
            task.finished_at = utcnow()
            task.updated_at = utcnow()
            session.flush()
            record_audit_event(
                session,
                actor_id=actor_id,
                action="plan.task_settled",
                entity_type="plan_task",
                entity_id=task.id,
                project_id=plan.project_id,
                details=plans_service.plan_task_snapshot(task),
            )
            session.commit()
            return
        agent_session = resume_agent_session(
            session,
            settings=settings,
            session_id=task.agent_session_id,
            actor_id=actor_id,
            provider=provider,
        )
        task.status = _map_agent_session_status(agent_session.status)
        task.output_summary = {
            "agent_session": agent_campaigns_service.session_snapshot(agent_session),
            "outcome": agent_session.outcome,
            "termination_reason": agent_session.termination_reason,
        }
        if task.status == "awaiting_approval":
            task.error = None
        elif task.status in ("blocked", "failed", "cancelled"):
            task.error = (
                agent_session.error
                or agent_session.termination_reason
                or f"Agent session {agent_session.status}"
            )
        if task.status != "awaiting_approval":
            task.finished_at = utcnow()
        task.updated_at = utcnow()
        session.flush()
        record_audit_event(
            session,
            actor_id=actor_id,
            action="plan.task_settled",
            entity_type="plan_task",
            entity_id=task.id,
            project_id=plan.project_id,
            details=plans_service.plan_task_snapshot(task),
        )
        session.commit()
        return
    if task.task_type != "recon_loop" or not task.loop_run_id:
        task.status = "failed"
        task.error = "Awaiting task has no linked recon loop"
        task.finished_at = utcnow()
        task.updated_at = utcnow()
        return
    loop_run = loops_service.get_loop_run(session, task.loop_run_id)
    if loop_run.status in ("awaiting_approval", "queued", "running"):
        if loop_run.status == "running":
            raise BroskiError(
                "Linked loop is still running",
                code="loop_job_in_progress",
                status_code=409,
                details={"loop_run_id": loop_run.id, "plan_id": plan.id},
            )
        summary = resume_recon_loop(
            session,
            settings=settings,
            loop_run_id=loop_run.id,
            actor_id=actor_id,
            provider=provider,
        )
        task.status = _map_loop_status(summary.status)
        task.output_summary = summary.model_dump()
        task.loop_run_id = summary.loop_run_id or task.loop_run_id
        if task.status == "awaiting_approval":
            task.error = None
        elif task.status in ("blocked", "failed", "cancelled"):
            task.error = summary.stop_reason or "; ".join(summary.llm_errors) or "Loop blocked"
    else:
        task.status = _map_loop_status(loop_run.status)
        task.output_summary = _loop_run_output(loop_run)
        if task.status in ("blocked", "failed", "cancelled"):
            task.error = loop_run.error or loop_run.stop_reason or f"Loop {loop_run.status}"
    if task.status != "awaiting_approval":
        task.finished_at = utcnow()
    task.updated_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="plan.task_settled",
        entity_type="plan_task",
        entity_id=task.id,
        project_id=plan.project_id,
        details=plans_service.plan_task_snapshot(task),
    )
    session.commit()


def _run_analysis_task(
    task_type: str,
    context: AgentContext,
) -> AgentOutcome:
    spec = AGENT_REGISTRY.get(task_type)
    if spec is None or spec.factory is None:
        raise ValidationError(f"Unsupported analysis task '{task_type}'", code="invalid_plan_task")
    if not spec.available:
        raise ValidationError(
            f"Agent '{spec.agent_id}' is unavailable for task '{task_type}'",
            code="agent_unavailable",
        )
    return spec.factory().run(context)


def _finalize_cycle(
    session: Session,
    *,
    settings: Settings,
    plan: AssessmentPlan,
    actor_id: str,
    is_resume: bool,
    planner_mode: str,
    planner_provider: str | None,
    planner_model: str | None,
    skill_id: str | None,
    skill_version: str | None,
    llm_errors: list[str],
    budget_ledger: LLMBudgetLedger | None,
    initial_assessment_calls: int,
    initial_assessment_tokens: int,
    initial_calls: int,
    initial_tokens: int,
    execution_started: Any,
    task_provider_usage: dict[str, Any],
) -> AssessmentPlan:
    if not plan.last_decision:
        outcome_by_status = {
            "awaiting_approval": "await_approval",
            "completed": "complete",
            "blocked": "blocked",
            "failed": "failed",
            "cancelled": "cancelled",
        }
        _set_decision(
            session,
            plan,
            actor_id=actor_id,
            outcome=outcome_by_status.get(plan.status, "complete"),
            reason=plan.stop_reason or plan.status,
        )
    cycle_calls = budget_ledger.calls - initial_assessment_calls if budget_ledger is not None else 0
    cycle_tokens = (
        budget_ledger.total_tokens - initial_assessment_tokens if budget_ledger is not None else 0
    )
    plan.llm_calls = initial_calls + cycle_calls
    plan.llm_total_tokens = initial_tokens + cycle_tokens
    plan.llm_used = bool(plan.llm_used or cycle_calls > 0)
    plan.llm_errors = llm_errors
    if budget_ledger is not None:
        assessment = session.get(Assessment, plan.assessment_id)
        if assessment is not None:
            assessment.llm_calls = budget_ledger.calls
            assessment.llm_total_tokens = budget_ledger.total_tokens
            assessment.llm_phase_calls = dict(budget_ledger.phase_calls)
            assessment.updated_at = utcnow()
    if plan.status in ("awaiting_approval", "completed", "blocked", "failed", "cancelled"):
        plan.claimed_by = None
        plan.lease_expires_at = None
        plan.heartbeat_at = None
    terminal = plan.status in ("completed", "blocked", "failed", "cancelled")
    if terminal and plan.finished_at is None:
        plan.finished_at = utcnow()
    if terminal and plan.finalized_at is None:
        plan.finalized_at = utcnow()
    plan.updated_at = utcnow()
    session.flush()
    plans_service.record_checkpoint(
        session,
        plan=plan,
        node="finalized" if terminal else "cycle_finalized",
        state={
            "status": plan.status,
            "stop_reason": plan.stop_reason,
            "workflow_version": plan.workflow_version,
            "action": plan.last_decision.get("action"),
            "cycle_count": plan.cycle_count,
            "replan_count": plan.replan_count,
            "task_count": len(plan.tasks),
        },
    )

    tasks_summary = [
        {
            "id": task.id,
            "order_index": task.order_index,
            "task_type": task.task_type,
            "parameters": task.parameters,
            "depends_on": task.depends_on,
            "status": task.status,
            "error": task.error,
            "loop_run_id": task.loop_run_id,
            "report_id": task.report_id,
        }
        for task in sorted(plan.tasks, key=lambda item: item.order_index)
    ]
    core_summary: dict[str, Any] = {
        "plan_id": plan.id,
        "project_id": plan.project_id,
        "objective": plan.objective,
        "status": plan.status,
        "stop_reason": plan.stop_reason,
        "orchestration_mode": plan.orchestration_mode,
        "workflow_version": plan.workflow_version,
        "finalized_at": plan.finalized_at.isoformat() if plan.finalized_at else None,
        "planner_mode": planner_mode,
        "planner_provider": planner_provider,
        "planner_model": planner_model,
        "max_tasks": plan.max_tasks,
        "allow_recon_loop": plan.allow_recon_loop,
        "cycle_count": plan.cycle_count,
        "replan_count": plan.replan_count,
        "max_cycles": plan.max_cycles,
        "max_replans": plan.max_replans,
        "max_task_retries": plan.max_task_retries,
        "require_evidence_validation": plan.require_evidence_validation,
        "review_acknowledged": plan.review_acknowledged,
        "deadline_at": plan.deadline_at.isoformat() if plan.deadline_at else None,
        "preflight": plan.preflight,
        "last_decision": plan.last_decision,
        "decision_history": plan.decision_history,
        "task_count": len(tasks_summary),
        "tasks": tasks_summary,
        "llm_used": plan.llm_used,
        "llm_calls": plan.llm_calls,
        "llm_total_tokens": plan.llm_total_tokens,
        "llm_errors": llm_errors,
        "skill_id": skill_id,
        "skill_version": skill_version,
    }
    run_status = "succeeded" if plan.status == "completed" else "partial"
    run_row = AgentRun(
        project_id=plan.project_id,
        agent_name="master_orchestrator",
        status=run_status,
        input_summary={
            "project_id": plan.project_id,
            "plan_id": plan.id,
            "objective": plan.objective,
            "resume": is_resume,
            "max_tasks": plan.max_tasks,
            "allow_recon_loop": plan.allow_recon_loop,
        },
        output_summary=core_summary,
        provider=planner_provider,
        model=planner_model,
        skill_id=skill_id,
        skill_version=skill_version,
        usage={
            **task_provider_usage,
            "llm_calls": cycle_calls,
            "llm_total_tokens": cycle_tokens,
        },
        error="; ".join(llm_errors) if llm_errors else plan.error,
        started_at=execution_started,
        finished_at=utcnow(),
    )
    session.add(run_row)
    session.flush()
    core_summary["agent_run_id"] = run_row.id
    run_row.output_summary = core_summary
    plan.result_summary = core_summary
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="agent.run",
        entity_type="agent_run",
        entity_id=run_row.id,
        project_id=plan.project_id,
        details={
            "agent_name": "master_orchestrator",
            "status": run_status,
            "skill_id": skill_id,
            "skill_version": skill_version,
            "provider": planner_provider,
            "model": planner_model,
            "usage": run_row.usage,
        },
    )
    plan_action = {
        "awaiting_approval": "plan.paused",
        "completed": "plan.completed",
        "blocked": "plan.blocked",
        "failed": "plan.failed",
        "cancelled": "plan.cancelled",
    }.get(plan.status, "plan.updated")
    record_audit_event(
        session,
        actor_id=actor_id,
        action=plan_action,
        entity_type="plan",
        entity_id=plan.id,
        project_id=plan.project_id,
        details=core_summary,
    )
    from broski.domain import assessments as assessments_service

    assessments_service.sync_assessment_from_plan(session, plan)
    if terminal and settings.tool_runner.manager_url:
        manager_url = settings.tool_runner.manager_url.rstrip("/")
        headers: dict[str, str] = {}
        token = os.environ.get(settings.tool_runner.manager_token_env or "")
        if token:
            headers["X-Runner-Manager-Token"] = token
        with contextlib.suppress(Exception):
            httpx.delete(
                f"{manager_url}/sessions/{plan.assessment_id}",
                headers=headers,
                timeout=10.0,
            )
    session.commit()
    return plans_service.get_plan(session, plan.id)


def _cancel_requested(session: Session, plan_id: str) -> bool:
    value = session.scalar(
        select(AssessmentPlan.cancel_requested).where(AssessmentPlan.id == plan_id)
    )
    return bool(value)


def _concurrency_limit(settings: Settings, project: AssessmentProject) -> int:
    project = effective_project(project)  # type: ignore[assignment]
    configured = settings.plans.max_concurrent_tasks
    restriction = (project.restrictions or {}).get("max_concurrent_plan_tasks")
    if isinstance(restriction, int) and not isinstance(restriction, bool) and restriction > 0:
        return max(1, min(configured, restriction))
    return configured


def _run_plan_task_in_thread(
    session_bind: Any,
    *,
    settings: Settings,
    project_id: str,
    assessment_id: str | None = None,
    task_type: str,
    parameters: dict[str, Any],
    actor_id: str,
    provider: LLMProvider | None,
    budget_ledger: LLMBudgetLedger | None = None,
) -> dict[str, Any]:
    with Session(bind=session_bind, expire_on_commit=False) as task_session:
        from broski.db.assessment_context import use_assessment_context

        if provider is None:
            try:
                built = build_provider(settings)
            except Exception:
                built = None
            if built is not None and budget_ledger is not None:
                provider = AssessmentBudgetProvider(
                    built, budget_ledger, phase=_phase_for_task_type(task_type)
                )
            else:
                provider = built

        assessment = task_session.get(Assessment, assessment_id) if assessment_id else None
        if assessment is None:
            from broski.domain import assessments as assessments_service

            assessment = assessments_service.latest_assessment(task_session, project_id)
        context_manager = (
            use_assessment_context(assessment_context_for(assessment))
            if assessment is not None
            else use_assessment_context(None)
        )
        with context_manager:
            return _run_plan_task_body(
                task_session,
                settings=settings,
                project_id=project_id,
                task_type=task_type,
                parameters=parameters,
                actor_id=actor_id,
                provider=provider,
            )


def _run_plan_task_body(
    task_session: Session,
    *,
    settings: Settings,
    project_id: str,
    task_type: str,
    parameters: dict[str, Any],
    actor_id: str,
    provider: LLMProvider | None,
) -> dict[str, Any]:
    if True:
        registry_spec = AGENT_REGISTRY.get(task_type)
        if registry_spec is None or not registry_spec.available:
            return {
                "status": "failed",
                "output_summary": {},
                "error": f"Agent/task '{task_type}' is unavailable",
                "retryable": False,
            }
        project = project_service.get_project(task_session, project_id)
        if task_type == "recon_suite":
            suite = run_recon_analysis_suite(
                task_session,
                settings=settings,
                project_id=project_id,
                actor_id=actor_id,
                provider=provider,
            )
            ok = suite.status in ("succeeded", "partial")
            return {
                "status": "completed" if ok else "failed",
                "output_summary": {"recon_suite": suite.model_dump()},
                "error": None if ok else "Recon suite failed",
                "retryable": False,
            }
        if task_type == "research_suite":
            research_suite = run_research_analysis_suite(
                task_session,
                settings=settings,
                project_id=project_id,
                actor_id=actor_id,
                provider=provider,
            )
            research_ok = research_suite.status in ("succeeded", "partial")
            return {
                "status": "completed" if research_ok else "failed",
                "output_summary": {"research_suite": research_suite.model_dump()},
                "error": None if research_ok else "Research suite failed",
                "retryable": False,
            }
        if task_type == "validation_suite":
            validation_suite = run_validation_analysis_suite(
                task_session,
                settings=settings,
                project_id=project_id,
                actor_id=actor_id,
                provider=provider,
            )
            validation_ok = validation_suite.status == "succeeded"
            return {
                "status": "completed" if validation_ok else "failed",
                "output_summary": {"validation_suite": validation_suite.model_dump()},
                "error": None if validation_ok else "Validation suite failed",
                "retryable": False,
            }
        if task_type == "lab_command":
            from broski.agents.capability_executor import execute_capability

            try:
                execution = execute_capability(
                    task_session,
                    settings=settings,
                    project_id=project_id,
                    capability_id="autonomous_lab_command",
                    actor_id=actor_id,
                    parameters=parameters,
                )
            except BroskiError as exc:
                return {
                    "status": "failed",
                    "output_summary": {"lab_command": {"error": exc.code}},
                    "error": f"{exc.code}: {exc.message}",
                    "retryable": False,
                }
            return {
                "status": "completed" if execution.status == "completed" else "failed",
                "output_summary": {"lab_command": execution.summary},
                "error": None if execution.status == "completed" else "Lab command failed",
                "retryable": False,
            }
        if task_type == "exploitation_suite":
            sweep = exploitation_service.run_exploitation_sweep(
                task_session,
                settings=settings,
                project_id=project_id,
                actor_id=actor_id,
                provider=provider,
            )
            exploitation_ok = not sweep["errors"] or sweep["prepared"] > 0
            return {
                "status": "completed" if exploitation_ok else "failed",
                "output_summary": {"exploitation_suite": sweep},
                "error": (
                    None if exploitation_ok else "Exploitation sweep could not prepare any requests"
                ),
                "retryable": False,
            }
        if task_type in PASSIVE_AGENT_TASK_TYPES:
            outcome = _run_analysis_task(
                task_type,
                AgentContext(
                    session=task_session,
                    settings=settings,
                    project=project,
                    actor_id=actor_id,
                    provider=provider,
                ),
            )
            return {
                "status": "completed" if outcome.status in ("succeeded", "partial") else "failed",
                "output_summary": {
                    "agent_name": outcome.agent_name,
                    "agent_status": outcome.status,
                    "agent_run_id": outcome.run_id,
                    "agent_error": outcome.error,
                    "result": outcome.output_summary,
                },
                "error": (
                    None
                    if outcome.status in ("succeeded", "partial")
                    else (outcome.error or "Agent failed")
                ),
            }
        if task_type == "recon_loop":
            max_iterations = int(parameters.get("max_iterations", 3))
            loop_summary = run_recon_loop(
                task_session,
                settings=settings,
                project_id=project_id,
                actor_id=actor_id,
                provider=provider,
                max_iterations=max_iterations,
            )
            status = _map_loop_status(loop_summary.status)
            error = None
            if status in ("blocked", "failed", "cancelled"):
                error = (
                    loop_summary.stop_reason or "; ".join(loop_summary.llm_errors) or "Loop blocked"
                )
            retryable = status not in ("blocked", "cancelled") and loop_summary.stop_reason not in (
                "approval_denied",
                "denied",
                "budget_exhausted",
                "missing_authorization",
                "no_scope_rules",
            )
            return {
                "status": status,
                "output_summary": loop_summary.model_dump(),
                "loop_run_id": loop_summary.loop_run_id,
                "error": error,
                "retryable": retryable,
            }
        if task_type == "agent_loop":
            goal = str(parameters.get("goal", "")).strip()
            agent_id = str(parameters.get("agent_id", "bounded_agent"))
            limits = build_agent_limits(settings, parameters)
            agent_session = run_agent_loop(
                task_session,
                settings=settings,
                project_id=project_id,
                actor_id=actor_id,
                goal=goal,
                agent_definition_id=agent_id,
                budget_limits=limits,
                no_progress_threshold=int(parameters.get("no_progress_threshold", 3)),
                no_progress_action=str(parameters.get("no_progress_action", "terminate")),
                provider=provider,
                worker_id="plan-worker",
            )
            task_status = _map_agent_session_status(agent_session.status)
            error = None
            if task_status in ("blocked", "failed", "cancelled"):
                error = (
                    agent_session.error
                    or agent_session.termination_reason
                    or f"Agent session {agent_session.status}"
                )
            return {
                "status": task_status,
                "output_summary": {
                    "agent_session": agent_campaigns_service.session_snapshot(agent_session),
                    "outcome": agent_session.outcome,
                    "termination_reason": agent_session.termination_reason,
                },
                "agent_session_id": agent_session.id,
                "error": error,
                "retryable": False,
            }
        if task_type == "report_generate":
            report_type = str(parameters.get("report_type", "technical"))
            report = reports_service.generate_report(
                task_session,
                actor_id=actor_id,
                project_id=project_id,
                report_type=report_type,
            )
            return {
                "status": "completed",
                "output_summary": {
                    "report_id": report.id,
                    "report_type": report.report_type,
                    "title": report.title,
                    "status": report.status,
                    "flagged_finding_ids": report.flagged_finding_ids,
                },
                "report_id": report.id,
                "error": None,
            }
        raise ValidationError(f"Unsupported plan task type '{task_type}'", code="invalid_plan_task")


def _apply_task_result(
    session: Session,
    *,
    plan: AssessmentPlan,
    task: PlanTask,
    result: dict[str, Any],
    actor_id: str,
) -> None:
    status = str(result.get("status", "failed"))
    task.status = status
    task.output_summary = dict(result.get("output_summary") or {})
    error = result.get("error")
    task.error = str(error) if error else None
    loop_run_id = result.get("loop_run_id")
    if isinstance(loop_run_id, str) and loop_run_id:
        task.loop_run_id = loop_run_id
    agent_session_id = result.get("agent_session_id")
    if isinstance(agent_session_id, str) and agent_session_id:
        task.agent_session_id = agent_session_id
    report_id = result.get("report_id")
    if isinstance(report_id, str) and report_id:
        task.report_id = report_id
    task.updated_at = utcnow()
    task.finished_at = None if status == "awaiting_approval" else utcnow()
    session.flush()
    action = {
        "completed": "plan.task_completed",
        "failed": "plan.task_failed",
        "blocked": "plan.task_blocked",
        "awaiting_approval": "plan.task_awaiting_approval",
    }.get(status, "plan.task_updated")
    record_audit_event(
        session,
        actor_id=actor_id,
        action=action,
        entity_type="plan_task",
        entity_id=task.id,
        project_id=plan.project_id,
        details=plans_service.plan_task_snapshot(task),
    )
    session.commit()


def _execute_plan_cycle(
    session: Session,
    *,
    settings: Settings,
    plan: AssessmentPlan,
    actor_id: str,
    provider: LLMProvider | None,
    is_resume: bool,
) -> AssessmentPlan:
    project = project_service.get_project(session, plan.project_id)
    llm_errors = list(plan.llm_errors or [])
    skill: Skill | None = None
    try:
        skill = get_skill(settings, "assessment-orchestration")
    except BroskiError as exc:
        llm_errors.append(f"planner skill unavailable: {exc.message}")
    skill_id = skill.manifest.id if skill is not None else None
    skill_version = skill.manifest.version if skill is not None else None
    initial_calls = plan.llm_calls
    initial_tokens = plan.llm_total_tokens
    assessment = session.get(Assessment, plan.assessment_id)
    assessment_budget = (
        resolve_assessment_llm_budget(assessment, settings)
        if assessment is not None
        else AssessmentLLMBudget.from_payload(None, settings=settings)
    )
    budget_ledger = LLMBudgetLedger(
        assessment_budget,
        initial_calls=assessment.llm_calls if assessment is not None else 0,
        initial_tokens=assessment.llm_total_tokens if assessment is not None else 0,
        initial_phase_calls=(
            dict(assessment.llm_phase_calls or {}) if assessment is not None else None
        ),
    )
    lab_skip_validation = assessment is not None and not getattr(
        assessment, "exploitation_requires_validation", True
    )
    initial_assessment_calls = budget_ledger.calls
    initial_assessment_tokens = budget_ledger.total_tokens
    budgeted = (
        AssessmentBudgetProvider(provider, budget_ledger, phase="planning")
        if provider is not None
        else None
    )
    execution_started = utcnow()
    planner_mode = "deterministic"
    planner_provider: str | None = None
    planner_model: str | None = None
    planner_usage: dict[str, Any] = {}

    limit_reason: str | None = None
    now_for_limits = utcnow()
    runtime_preflight = _revalidate_plan_preflight(session, plan)
    runtime_reason = _runtime_preflight_reason(runtime_preflight)
    if plan.deadline_at is not None and _as_utc(plan.deadline_at) <= now_for_limits:
        limit_reason = "plan_deadline_exceeded"
    elif plan.cycle_count >= plan.max_cycles:
        limit_reason = "plan_max_cycles_exceeded"
    elif runtime_reason is not None:
        limit_reason = runtime_reason
    if limit_reason is not None:
        plan.status = "blocked"
        plan.stop_reason = limit_reason
        plan.error = f"Plan stopped: {limit_reason}"
        for task in plan.tasks:
            if task.status in ("pending", "awaiting_approval"):
                task.status = "skipped"
                task.error = f"Plan stopped: {limit_reason}"
                task.finished_at = utcnow()
                task.updated_at = utcnow()
        plan.finished_at = utcnow()
        plan.updated_at = utcnow()
        if runtime_reason is not None:
            record_audit_event(
                session,
                actor_id=actor_id,
                action="plan.runtime_preflight_failed",
                entity_type="plan",
                entity_id=plan.id,
                project_id=plan.project_id,
                details=runtime_preflight,
            )
        _set_decision(
            session,
            plan,
            actor_id=actor_id,
            outcome="blocked",
            reason=limit_reason,
            extra={
                "warnings": [limit_reason],
                "runtime_preflight": runtime_preflight,
            },
        )
        session.flush()
        session.commit()
        return _finalize_cycle(
            session,
            settings=settings,
            plan=plan,
            actor_id=actor_id,
            is_resume=is_resume,
            planner_mode=planner_mode,
            planner_provider=planner_provider,
            planner_model=planner_model,
            skill_id=skill_id,
            skill_version=skill_version,
            llm_errors=llm_errors,
            budget_ledger=budget_ledger,
            initial_assessment_calls=initial_assessment_calls,
            initial_assessment_tokens=initial_assessment_tokens,
            initial_calls=initial_calls,
            initial_tokens=initial_tokens,
            execution_started=execution_started,
            task_provider_usage=planner_usage,
        )

    plan.cycle_count += 1
    plan.updated_at = utcnow()
    plans_service.record_checkpoint(
        session,
        plan=plan,
        node="cycle_started",
        state={
            "cycle": plan.cycle_count,
            "max_cycles": plan.max_cycles,
            "max_replans": plan.max_replans,
            "workflow_version": plan.workflow_version,
        },
    )
    session.flush()

    if not is_resume:
        if budgeted is None:
            llm_errors.append("planner: No LLM provider configured")
            planned_tasks = _default_tasks(
                plan.allow_recon_loop,
                plan.max_tasks,
                autonomous=plan.orchestration_mode == "autonomous",
                skip_validation=lab_skip_validation,
            )
        elif not budget_ledger.has_capacity("planning"):
            llm_errors.append("planner: LLM budget exhausted")
            planned_tasks = _default_tasks(
                plan.allow_recon_loop,
                plan.max_tasks,
                autonomous=plan.orchestration_mode == "autonomous",
                skip_validation=lab_skip_validation,
            )
        else:
            payload = {
                "orchestration_mode": plan.orchestration_mode,
                "project_snapshot": _project_snapshot(session, project),
                "recon": recon_service.recon_planning_context(session, project),
                "research": research_service.research_planning_context(session, project),
                "validation": validation_service.validation_planning_context(session, project),
                "objective": plan.objective,
                "max_tasks": plan.max_tasks,
                "allow_recon_loop": plan.allow_recon_loop,
                "allowed_task_types": list_plan_task_types(),
                "instructions": (
                    "Use authoritative tools only through allowlisted tasks; passive recon "
                    "agents before active recon_loop; run research_suite/research agents on "
                    "recon results, then validation_suite/validation agents to confirm or "
                    "refute research items before exploitation, vulnerability analysis and "
                    "reporting; if allow_recon_loop is true and max_tasks allows, include "
                    "exploitation_suite after validation_suite and keep report_generate as "
                    "the final task; exploitation_suite may prepare catalog PoCs for "
                    "confirmed items only (copilot mode waits for operator approval; auto "
                    "mode executes within scope/policy gates); use "
                    "recon/research/validation gaps to prioritize and replan within limits. "
                    "Never expand scope or self-approve."
                    + (
                        " LAB EXPERIMENT FLAG ACTIVE: skip validation_suite and all "
                        "validation agents; order research_suite directly before "
                        "exploitation_suite."
                        if lab_skip_validation
                        else ""
                    )
                ),
            }
            try:
                response = budgeted.chat(
                    [
                        LLMMessage(
                            role="user",
                            content=json.dumps(payload, sort_keys=True, default=str),
                        )
                    ],
                    system=build_system_prompt(PLAN_PLANNER_SYSTEM_PROMPT, skill),
                    max_tokens=settings.llm.max_tokens,
                )
            except Exception as exc:
                llm_errors.append(f"planner: {type(exc).__name__}: {exc}")
                planned_tasks = _default_tasks(
                    plan.allow_recon_loop,
                    plan.max_tasks,
                    autonomous=plan.orchestration_mode == "autonomous",
                    skip_validation=lab_skip_validation,
                )
            else:
                try:
                    parsed = extract_json(response.text)
                    raw_tasks = parsed.get("tasks") if isinstance(parsed, dict) else None
                    planned_tasks = _normalize_planned_tasks(
                        raw_tasks,
                        max_tasks=plan.max_tasks,
                        allow_recon_loop=plan.allow_recon_loop,
                    )
                except ValidationError as exc:
                    llm_errors.append(f"planner response rejected: {exc.message}")
                    planned_tasks = _default_tasks(
                        plan.allow_recon_loop,
                        plan.max_tasks,
                        autonomous=plan.orchestration_mode == "autonomous",
                    )
                else:
                    planner_mode = "llm"
                    planner_provider = response.provider
                    planner_model = response.model
                    _accumulate_usage(planner_usage, response.usage)

        previous_id: str | None = None
        task_ids_by_index: dict[int, str] = {}
        for order_index, item in enumerate(planned_tasks, start=1):
            depends_indexes = item.get("depends_on_indexes")
            if depends_indexes is None:
                depends_on = [previous_id] if previous_id is not None else []
            else:
                depends_on = [task_ids_by_index[index] for index in depends_indexes]
            task = plans_service.add_plan_task(
                session,
                plan=plan,
                order_index=order_index,
                task_type=item["task_type"],
                parameters=item["parameters"],
                depends_on=depends_on,
                input_summary={
                    "objective": plan.objective,
                    "planner": planner_mode,
                },
            )
            task_ids_by_index[order_index] = task.id
            previous_id = task.id
        plan.status = "running"
        plan.stop_reason = None
        plan.error = None
        plan.finished_at = None
        if plan.started_at is None:
            plan.started_at = utcnow()
        plan.updated_at = utcnow()
        session.flush()
        record_audit_event(
            session,
            actor_id=actor_id,
            action="plan.started",
            entity_type="plan",
            entity_id=plan.id,
            project_id=plan.project_id,
            details={
                "max_tasks": plan.max_tasks,
                "allow_recon_loop": plan.allow_recon_loop,
                "planner_mode": planner_mode,
                "task_count": len(planned_tasks),
            },
        )
        session.commit()
    else:
        awaiting = next((task for task in plan.tasks if task.status == "awaiting_approval"), None)
        if awaiting is not None:
            _settle_awaiting_task(
                session,
                settings=settings,
                plan=plan,
                task=awaiting,
                actor_id=actor_id,
                provider=_budget_provider_for_task(provider, budget_ledger, awaiting.task_type),
            )
            if awaiting.status == "awaiting_approval":
                plan.status = "awaiting_approval"
                plan.stop_reason = "approval_required"
                plan.updated_at = utcnow()
                session.flush()
            elif awaiting.status in ("blocked", "failed", "cancelled"):
                plan.status = "failed" if awaiting.status == "failed" else "blocked"
                plan.stop_reason = "task_failed" if awaiting.status == "failed" else "task_blocked"
                plan.error = awaiting.error
                plan.finished_at = utcnow()
                plan.updated_at = utcnow()
                _mark_remaining_skipped(plan)
                session.flush()
            else:
                plan.status = "running"
                plan.stop_reason = None
                plan.error = None
        else:
            plan.status = "running"
            plan.stop_reason = None
            plan.error = None
        if plan.status == "awaiting_approval":
            _set_decision(
                session,
                plan,
                actor_id=actor_id,
                outcome="await_approval",
                reason="approval_required",
            )
        elif plan.status in ("failed", "blocked"):
            _set_decision(
                session,
                plan,
                actor_id=actor_id,
                outcome=plan.status,
                reason=plan.stop_reason or plan.status,
                extra={"error": plan.error},
            )
        if plan.status == "running":
            record_audit_event(
                session,
                actor_id=actor_id,
                action="plan.resumed",
                entity_type="plan",
                entity_id=plan.id,
                project_id=plan.project_id,
                details={"resumed_by": actor_id, "plan_id": plan.id},
            )
            session.commit()

    if plan.status == "running":
        max_concurrency = _concurrency_limit(settings, project)
        ordered = sorted(plan.tasks, key=lambda item: item.order_index)
        by_id = {task.id: task for task in ordered}
        active: dict[Future[dict[str, Any]], str] = {}
        stop_starting = False
        with ThreadPoolExecutor(
            max_workers=max_concurrency,
            thread_name_prefix=f"plan-{plan.id[:8]}",
        ) as executor:
            while True:
                if not stop_starting and _cancel_requested(session, plan.id):
                    stop_starting = True
                if not stop_starting:
                    for task in ordered:
                        if task.status != "pending":
                            continue
                        dependency_statuses = [
                            by_id[item].status if item in by_id else "missing"
                            for item in task.depends_on
                        ]
                        if any(
                            status in ("failed", "blocked", "cancelled", "skipped", "missing")
                            for status in dependency_statuses
                        ):
                            task.status = "blocked"
                            task.error = "Dependency not completed"
                            task.finished_at = utcnow()
                            task.updated_at = utcnow()
                            session.flush()
                            record_audit_event(
                                session,
                                actor_id=actor_id,
                                action="plan.task_blocked",
                                entity_type="plan_task",
                                entity_id=task.id,
                                project_id=plan.project_id,
                                details=plans_service.plan_task_snapshot(task),
                            )
                            session.commit()
                            stop_starting = True
                            break
                    if not stop_starting:
                        ready = [
                            task
                            for task in ordered
                            if task.status == "pending"
                            and all(
                                by_id[item].status == "completed"
                                for item in task.depends_on
                                if item in by_id
                            )
                            and all(item in by_id for item in task.depends_on)
                        ]
                        for task in ready:
                            if len(active) >= max_concurrency:
                                break
                            task.status = "running"
                            task.started_at = utcnow()
                            task.updated_at = utcnow()
                            task.error = None
                            task.input_summary = {
                                **dict(task.input_summary or {}),
                                "task_type": task.task_type,
                                "parameters": task.parameters,
                                "project_id": plan.project_id,
                            }
                            session.flush()
                            record_audit_event(
                                session,
                                actor_id=actor_id,
                                action="plan.task_started",
                                entity_type="plan_task",
                                entity_id=task.id,
                                project_id=plan.project_id,
                                details=plans_service.plan_task_snapshot(task),
                            )
                            session.commit()
                            future = executor.submit(
                                _run_plan_task_in_thread,
                                session.get_bind(),
                                settings=settings,
                                project_id=plan.project_id,
                                assessment_id=plan.assessment_id,
                                task_type=task.task_type,
                                parameters=dict(task.parameters),
                                actor_id=actor_id,
                                provider=_budget_provider_for_task(
                                    provider, budget_ledger, task.task_type
                                ),
                                budget_ledger=budget_ledger,
                            )
                            active[future] = task.id

                if active:
                    done, _ = wait(active.keys(), return_when=FIRST_COMPLETED)
                    for future in done:
                        task_id = active.pop(future)
                        task = by_id[task_id]
                        try:
                            result = future.result()
                        except Exception as exc:
                            result = {
                                "status": "failed",
                                "output_summary": {},
                                "error": f"{type(exc).__name__}: {exc}"[:2000],
                            }
                        result = _validate_task_result(result)
                        _apply_task_result(
                            session,
                            plan=plan,
                            task=task,
                            result=result,
                            actor_id=actor_id,
                        )
                        if (
                            task.status == "failed"
                            and result.get("retryable", True) is not False
                            and task.attempt_count <= plan.max_task_retries
                            and not _cancel_requested(session, plan.id)
                        ):
                            previous_error = task.error or "Task failed"
                            task.attempt_count += 1
                            task.status = "pending"
                            task.error = None
                            task.started_at = None
                            task.finished_at = None
                            task.updated_at = utcnow()
                            session.flush()
                            record_audit_event(
                                session,
                                actor_id=actor_id,
                                action="plan.task_retry_scheduled",
                                entity_type="plan_task",
                                entity_id=task.id,
                                project_id=plan.project_id,
                                details={
                                    "task_id": task.id,
                                    "task_type": task.task_type,
                                    "attempt_count": task.attempt_count,
                                    "max_task_retries": plan.max_task_retries,
                                    "previous_error": previous_error,
                                },
                            )
                            session.commit()
                        elif task.status == "awaiting_approval" or task.status in (
                            "failed",
                            "blocked",
                            "cancelled",
                        ):
                            stop_starting = True
                    continue

                if stop_starting:
                    if _cancel_requested(session, plan.id):
                        for task in ordered:
                            if task.status in ("pending", "awaiting_approval"):
                                if task.task_type == "recon_loop" and task.loop_run_id:
                                    loop_run = loops_service.get_loop_run(session, task.loop_run_id)
                                    if loop_run.status not in (
                                        "completed",
                                        "blocked",
                                        "cancelled",
                                        "failed",
                                    ):
                                        loops_service.cancel_loop_run(
                                            session,
                                            loop_run_id=loop_run.id,
                                            actor_id=actor_id,
                                        )
                                task.status = "cancelled"
                                task.error = "Plan cancelled"
                                task.finished_at = utcnow()
                                task.updated_at = utcnow()
                        plan.status = "cancelled"
                        plan.stop_reason = "cancelled"
                        plan.cancel_requested = True
                        plan.finished_at = utcnow()
                        plan.updated_at = utcnow()
                        _set_decision(
                            session,
                            plan,
                            actor_id=actor_id,
                            outcome="cancelled",
                            reason="cancelled",
                        )
                        session.flush()
                        record_audit_event(
                            session,
                            actor_id=actor_id,
                            action="plan.cancelled",
                            entity_type="plan",
                            entity_id=plan.id,
                            project_id=plan.project_id,
                            details=plans_service.plan_snapshot(plan),
                        )
                        session.commit()
                        break
                    awaiting_tasks = [
                        task for task in ordered if task.status == "awaiting_approval"
                    ]
                    if awaiting_tasks:
                        plan.status = "awaiting_approval"
                        plan.stop_reason = "approval_required"
                        plan.error = None
                        plan.finished_at = None
                        plan.updated_at = utcnow()
                        _set_decision(
                            session,
                            plan,
                            actor_id=actor_id,
                            outcome="await_approval",
                            reason="approval_required",
                            extra={"awaiting_task_ids": [task.id for task in awaiting_tasks]},
                        )
                        session.flush()
                        record_audit_event(
                            session,
                            actor_id=actor_id,
                            action="plan.paused",
                            entity_type="plan",
                            entity_id=plan.id,
                            project_id=plan.project_id,
                            details={
                                "plan_id": plan.id,
                                "task_ids": [task.id for task in awaiting_tasks],
                                "loop_run_ids": [
                                    task.loop_run_id for task in awaiting_tasks if task.loop_run_id
                                ],
                            },
                        )
                        session.commit()
                    else:
                        failed_task = next(
                            (
                                task
                                for task in ordered
                                if task.status in ("failed", "blocked", "cancelled")
                            ),
                            None,
                        )
                        plan.status = (
                            "failed"
                            if failed_task is not None and failed_task.status == "failed"
                            else "blocked"
                        )
                        plan.stop_reason = (
                            "task_failed"
                            if failed_task is not None and failed_task.status == "failed"
                            else "task_blocked"
                        )
                        plan.error = (
                            failed_task.error if failed_task is not None else "Plan stopped"
                        )
                        plan.finished_at = utcnow()
                        plan.updated_at = utcnow()
                        _mark_remaining_skipped(plan)
                        _set_decision(
                            session,
                            plan,
                            actor_id=actor_id,
                            outcome=plan.status,
                            reason=plan.stop_reason or plan.status,
                            extra={
                                "error": plan.error,
                                "failed_task_id": (failed_task.id if failed_task else None),
                            },
                        )
                        session.flush()
                        session.commit()
                    break

                pending = [task for task in ordered if task.status == "pending"]
                if not pending:
                    observation = _observe_plan(session, plan)
                    if _cancel_requested(session, plan.id):
                        plan.status = "cancelled"
                        plan.stop_reason = "cancelled"
                        plan.cancel_requested = True
                        plan.finished_at = utcnow()
                        plan.updated_at = utcnow()
                        _set_decision(
                            session,
                            plan,
                            actor_id=actor_id,
                            outcome="cancelled",
                            reason="cancel_requested",
                            observation=observation,
                        )
                        session.flush()
                        session.commit()
                        break
                    runtime_preflight = _revalidate_plan_preflight(session, plan)
                    runtime_reason = _runtime_preflight_reason(runtime_preflight)
                    if runtime_reason is not None:
                        plan.status = "blocked"
                        plan.stop_reason = runtime_reason
                        plan.error = f"Plan stopped: {runtime_reason}"
                        plan.finished_at = utcnow()
                        plan.updated_at = utcnow()
                        record_audit_event(
                            session,
                            actor_id=actor_id,
                            action="plan.runtime_preflight_failed",
                            entity_type="plan",
                            entity_id=plan.id,
                            project_id=plan.project_id,
                            details=runtime_preflight,
                        )
                        _set_decision(
                            session,
                            plan,
                            actor_id=actor_id,
                            outcome="blocked",
                            reason=runtime_reason,
                            observation=observation,
                            extra={
                                "warnings": [runtime_reason],
                                "runtime_preflight": runtime_preflight,
                            },
                        )
                        session.flush()
                        session.commit()
                        break
                    gaps = observation.get("gaps", [])
                    now = utcnow()
                    replan_block_reason: str | None = None
                    if not gaps:
                        replan_block_reason = None
                    elif plan.replan_count >= plan.max_replans:
                        replan_block_reason = "replan_limit_reached"
                    elif len(plan.tasks) >= plan.max_tasks:
                        replan_block_reason = "task_limit_reached"
                    elif plan.cycle_count >= plan.max_cycles:
                        replan_block_reason = "cycle_limit_reached"
                    elif plan.deadline_at is not None and _as_utc(plan.deadline_at) <= now:
                        replan_block_reason = "deadline_exceeded"
                    else:
                        added_tasks, replan_mode = _append_replan_tasks(
                            session,
                            plan,
                            observation,
                            settings=settings,
                            budgeted=budgeted,
                            actor_id=actor_id,
                            llm_errors=llm_errors,
                        )
                        if added_tasks:
                            _set_decision(
                                session,
                                plan,
                                actor_id=actor_id,
                                outcome="replan",
                                reason="observation_gaps",
                                observation=observation,
                                extra={
                                    "replan_mode": replan_mode,
                                    "added_task_ids": [task.id for task in added_tasks],
                                },
                            )
                            plan.status = "running"
                            plan.stop_reason = None
                            plan.error = None
                            plan.finished_at = None
                            plan.updated_at = utcnow()
                            session.flush()
                            session.commit()
                            ordered = sorted(plan.tasks, key=lambda item: item.order_index)
                            by_id = {task.id: task for task in ordered}
                            continue
                        replan_block_reason = "no_new_tasks"

                    validation_gaps = [
                        str(gap.get("code"))
                        for gap in gaps
                        if isinstance(gap, dict)
                        and gap.get("code")
                        in (
                            "untriaged_findings",
                            "unvalidated_findings",
                            "unassessed_findings",
                        )
                    ]
                    if (
                        plan.require_evidence_validation
                        and validation_gaps
                        and not plan.review_acknowledged
                    ):
                        plan.status = "awaiting_approval"
                        plan.stop_reason = "review_required"
                        plan.error = None
                        plan.finished_at = None
                        plan.updated_at = utcnow()
                        _set_decision(
                            session,
                            plan,
                            actor_id=actor_id,
                            outcome="await_review",
                            reason="review_required",
                            observation=observation,
                            extra={
                                "validation_gaps": validation_gaps,
                                "replan_blocked_reason": replan_block_reason,
                                "warnings": ["evidence_review_required"],
                            },
                        )
                        session.flush()
                        session.commit()
                        break

                    report_generated = bool(observation.get("report_generated"))
                    warnings: list[str] = []
                    if not report_generated:
                        warnings.append("report_not_generated")
                    if gaps and replan_block_reason is not None:
                        warnings.append(replan_block_reason)
                        warnings.append("unresolved_gaps")
                    if plan.review_acknowledged:
                        warnings.append("review_acknowledged")
                    plan.status = "completed"
                    plan.stop_reason = "all_tasks_completed"
                    plan.error = None
                    plan.finished_at = utcnow()
                    plan.updated_at = utcnow()
                    _set_decision(
                        session,
                        plan,
                        actor_id=actor_id,
                        outcome="complete",
                        reason="all_tasks_completed",
                        observation=observation,
                        extra={
                            "report_generated": report_generated,
                            "report_missing": not report_generated,
                            "replan_blocked_reason": replan_block_reason,
                            "validation_gaps": validation_gaps,
                            "warnings": warnings,
                        },
                    )
                    session.flush()
                    session.commit()
                    break

                for task in pending:
                    task.status = "blocked"
                    task.error = "Dependency not completed"
                    task.finished_at = utcnow()
                    task.updated_at = utcnow()
                    session.flush()
                    record_audit_event(
                        session,
                        actor_id=actor_id,
                        action="plan.task_blocked",
                        entity_type="plan_task",
                        entity_id=task.id,
                        project_id=plan.project_id,
                        details=plans_service.plan_task_snapshot(task),
                    )
                plan.status = "blocked"
                plan.stop_reason = "task_dependency_failed"
                plan.error = "No runnable tasks (unresolved dependencies)"
                plan.finished_at = utcnow()
                plan.updated_at = utcnow()
                _set_decision(
                    session,
                    plan,
                    actor_id=actor_id,
                    outcome="blocked",
                    reason="task_dependency_failed",
                    extra={"error": plan.error},
                )
                session.flush()
                session.commit()
                break

    return _finalize_cycle(
        session,
        settings=settings,
        plan=plan,
        actor_id=actor_id,
        is_resume=is_resume,
        planner_mode=planner_mode,
        planner_provider=planner_provider,
        planner_model=planner_model,
        skill_id=skill_id,
        skill_version=skill_version,
        llm_errors=llm_errors,
        budget_ledger=budget_ledger,
        initial_assessment_calls=initial_assessment_calls,
        initial_assessment_tokens=initial_assessment_tokens,
        initial_calls=initial_calls,
        initial_tokens=initial_tokens,
        execution_started=execution_started,
        task_provider_usage=planner_usage,
    )


def create_assessment_plan(
    session: Session,
    *,
    settings: Settings,
    project_id: str,
    actor_id: str,
    objective: str | None = None,
    max_tasks: int = DEFAULT_PLAN_TASKS,
    allow_recon_loop: bool = False,
    background: bool = False,
    scheduled_for: datetime | None = None,
    orchestration_mode: str = "standard",
    provider: LLMProvider | None = None,
) -> AssessmentPlan:
    if (
        isinstance(max_tasks, bool)
        or not isinstance(max_tasks, int)
        or not 1 <= max_tasks <= MAX_PLAN_TASKS
    ):
        raise ValidationError(
            f"max_tasks must be between 1 and {MAX_PLAN_TASKS}",
            code="invalid_plan_config",
        )
    if orchestration_mode not in ("standard", "autonomous"):
        raise ValidationError(
            "orchestration_mode must be 'standard' or 'autonomous'",
            code="invalid_plan_config",
        )
    scheduled_utc: datetime | None = None
    if scheduled_for is not None:
        if scheduled_for.tzinfo is None:
            scheduled_utc = scheduled_for.replace(tzinfo=UTC)
        else:
            scheduled_utc = scheduled_for.astimezone(UTC)
    queued = background or scheduled_utc is not None
    project = project_service.get_project(session, project_id)
    preflight = _build_plan_preflight(project, allow_recon_loop=allow_recon_loop)
    if allow_recon_loop and not preflight["passed"]:
        record_audit_event(
            session,
            actor_id=actor_id,
            action="plan.preflight_failed",
            entity_type="project",
            entity_id=project.id,
            project_id=project.id,
            details={"allow_recon_loop": True, **preflight},
        )
        session.commit()
        raise ValidationError(
            "Plan preflight failed for active tasks: " + ", ".join(preflight["issues"]),
            code="plan_preflight_failed",
        )
    start_base = (
        scheduled_utc if scheduled_utc is not None and scheduled_utc > utcnow() else utcnow()
    )
    deadline_at = start_base + timedelta(minutes=settings.plans.max_runtime_minutes)
    cleaned_objective = objective.strip() if isinstance(objective, str) else None
    if cleaned_objective == "":
        cleaned_objective = None
    plan = plans_service.create_plan(
        session,
        project_id=project.id,
        requested_by=actor_id,
        objective=cleaned_objective,
        max_tasks=max_tasks,
        allow_recon_loop=allow_recon_loop,
        status="queued" if queued else "running",
        scheduled_for=scheduled_utc,
        max_cycles=settings.plans.max_cycles,
        max_replans=settings.plans.max_replans,
        max_task_retries=settings.plans.max_task_retries,
        require_evidence_validation=settings.plans.require_evidence_validation,
        orchestration_mode=orchestration_mode,
        deadline_at=deadline_at,
        preflight=preflight,
    )
    plans_service.record_checkpoint(
        session,
        plan=plan,
        node="preflight",
        state={
            "preflight": preflight,
            "orchestration_mode": plan.orchestration_mode,
            "workflow_version": plan.workflow_version,
            "limits": {
                "max_tasks": plan.max_tasks,
                "max_cycles": plan.max_cycles,
                "max_replans": plan.max_replans,
                "max_task_retries": plan.max_task_retries,
                "require_evidence_validation": plan.require_evidence_validation,
                "deadline_at": (plan.deadline_at.isoformat() if plan.deadline_at else None),
            },
        },
    )
    record_audit_event(
        session,
        actor_id=actor_id,
        action="plan.preflight",
        entity_type="plan",
        entity_id=plan.id,
        project_id=project.id,
        details=preflight,
    )
    record_audit_event(
        session,
        actor_id=actor_id,
        action="plan.created",
        entity_type="plan",
        entity_id=plan.id,
        project_id=project.id,
        details={**plans_service.plan_snapshot(plan), "background": queued},
    )
    if scheduled_utc is not None:
        record_audit_event(
            session,
            actor_id=actor_id,
            action="plan.scheduled",
            entity_type="plan",
            entity_id=plan.id,
            project_id=project.id,
            details={
                "plan_id": plan.id,
                "scheduled_for": scheduled_utc.isoformat(),
                "project_id": project.id,
            },
        )
    session.commit()
    plan = plans_service.get_plan(session, plan.id)
    if queued:
        return plan
    return _execute_plan_cycle(
        session,
        settings=settings,
        plan=plan,
        actor_id=actor_id,
        provider=provider,
        is_resume=False,
    )


def process_queued_plan(
    session: Session,
    *,
    settings: Settings,
    plan_id: str,
    actor_id: str = "worker",
    provider: LLMProvider | None = None,
) -> AssessmentPlan:
    plan = plans_service.get_plan(session, plan_id)
    if plan.status not in ("queued", "running"):
        return plan
    is_resume = any(task.status == "awaiting_approval" for task in plan.tasks)
    return _execute_plan_cycle(
        session,
        settings=settings,
        plan=plan,
        actor_id=actor_id,
        provider=provider,
        is_resume=is_resume,
    )


def resume_assessment_plan(
    session: Session,
    *,
    settings: Settings,
    plan_id: str,
    actor_id: str,
    provider: LLMProvider | None = None,
) -> AssessmentPlan:
    plan = plans_service.get_plan(session, plan_id)
    queued_for_resume = plan.status == "queued" and any(
        task.status == "awaiting_approval" for task in plan.tasks
    )
    if plan.status != "awaiting_approval" and not queued_for_resume:
        raise BroskiError(
            "Only assessment plans awaiting approval can be resumed "
            f"(current status: {plan.status})",
            code="plan_not_resumable",
            status_code=409,
        )
    if plan.stop_reason == "review_required":
        plan.review_acknowledged = True
        plan.updated_at = utcnow()
        record_audit_event(
            session,
            actor_id=actor_id,
            action="plan.review_acknowledged",
            entity_type="plan",
            entity_id=plan.id,
            project_id=plan.project_id,
            details={"plan_id": plan.id, "acknowledged_by": actor_id},
        )
        session.flush()
        session.commit()
    return _execute_plan_cycle(
        session,
        settings=settings,
        plan=plan,
        actor_id=actor_id,
        provider=provider,
        is_resume=True,
    )
