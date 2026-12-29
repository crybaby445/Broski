"""Gateway-backed handler for agent request_tool actions."""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from broski.agents.contracts import RequestToolAction
from broski.agents.handlers import ActionHandlerContext, ActionHandlerResult
from broski.core.errors import BroskiError
from broski.db.models import (
    ApprovalRequest,
    Job,
    ReconCoverage,
    ReconEndpoint,
    ReconLead,
)
from broski.domain.audit import record_audit_event
from broski.domain.capabilities import CapabilityResolution, resolve_tool_capability
from broski.tools import gateway

_DENY_SUMMARY_KEYS = frozenset(
    {
        "body_preview",
        "headers",
        "header_items",
        "raw_output",
        "raw_body",
        "body",
        "response_body",
        "content",
    }
)


def _sanitize_summary_value(value: Any, *, depth: int = 0) -> Any:
    if depth > 4:
        return "<truncated>"
    if value is None or isinstance(value, bool | int | float):
        return value
    if isinstance(value, str):
        return value[:500]
    if isinstance(value, list):
        return [_sanitize_summary_value(item, depth=depth + 1) for item in value[:20]]
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in list(value.items())[:40]:
            key_text = str(key)
            if key_text.lower() in _DENY_SUMMARY_KEYS:
                continue
            cleaned[key_text] = _sanitize_summary_value(item, depth=depth + 1)
        return cleaned
    return str(value)[:200]


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value[:200] if isinstance(item, str)]


def _evidence_items(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    items: list[dict[str, Any]] = []
    for item in value[:50]:
        if not isinstance(item, dict):
            continue
        cleaned: dict[str, Any] = {}
        for key in ("id", "kind", "filename", "sha256"):
            raw = item.get(key)
            if isinstance(raw, str | int) or raw is None:
                cleaned[key] = raw
        if cleaned:
            items.append(cleaned)
    return items


def _count_for_project(db: Session, model: Any, project_id: str) -> int:
    return int(
        db.scalar(
            select(func.count()).select_from(model).where(model.project_id == project_id)
        )
        or 0
    )


def build_tool_observation(
    db: Session, *, job: Job, project_id: str
) -> dict[str, Any]:
    raw_summary = dict(job.result_summary or {})
    return {
        "job_id": job.id,
        "status": job.status,
        "method": job.method,
        "target": job.target,
        "port": job.port,
        "protocol": job.protocol,
        "summary": _sanitize_summary_value(raw_summary.get("summary")),
        "evidence": _evidence_items(raw_summary.get("evidence")),
        "asset_ids": _string_list(raw_summary.get("asset_ids")),
        "service_ids": _string_list(raw_summary.get("service_ids")),
        "finding_ids": _string_list(raw_summary.get("finding_ids")),
        "endpoint_ids": _string_list(raw_summary.get("endpoint_ids")),
        "recon": {
            "endpoint_count": _count_for_project(db, ReconEndpoint, project_id),
            "coverage_count": _count_for_project(db, ReconCoverage, project_id),
            "lead_count": _count_for_project(db, ReconLead, project_id),
        },
    }


def _audit_tool_event(
    context: ActionHandlerContext,
    *,
    action: str,
    details: dict[str, Any],
) -> None:
    record_audit_event(
        context.db,
        actor_id=context.actor_id,
        action=action,
        entity_type="agent_session",
        entity_id=context.agent_session.id,
        project_id=context.campaign.project_id,
        details={
            "campaign_id": context.campaign.id,
            "session_id": context.agent_session.id,
            **details,
        },
    )


def execute_request_tool_action(
    context: ActionHandlerContext,
) -> ActionHandlerResult:
    action = context.action
    if not isinstance(action, RequestToolAction):
        return ActionHandlerResult(
            status="failed",
            error="Gateway tool handler received a non-tool action",
        )
    resolution: CapabilityResolution = resolve_tool_capability(
        action.capability_id, action.method
    )
    if not resolution.ok:
        error = (
            f"{resolution.error_code}: {resolution.error_message}"
            if resolution.error_code
            else "Capability resolution failed"
        )
        _audit_tool_event(
            context,
            action="agent.tool_denied",
            details={
                "capability_id": action.capability_id,
                "method": action.method,
                "target": action.target,
                "code": resolution.error_code,
                "reason": resolution.error_message,
            },
        )
        return ActionHandlerResult(
            status="denied",
            error=error,
            result={
                "code": resolution.error_code,
                "reason": resolution.error_message,
                "capability_id": action.capability_id,
                "method": action.method,
            },
        )
    manifest = resolution.manifest
    if manifest is None or resolution.tool_spec is None:
        return ActionHandlerResult(
            status="denied",
            error="Capability manifest could not be resolved",
            result={"code": "unknown_agent_capability"},
        )

    try:
        job = gateway.submit_tool_job(
            context.db,
            settings=context.settings,
            actor_id=context.actor_id,
            project_id=context.campaign.project_id,
            method=action.method,
            target=action.target,
            port=action.port,
            protocol=action.protocol,
            parameters=dict(action.parameters or {}),
            execute_sync=True,
        )
    except BroskiError as exc:
        _audit_tool_event(
            context,
            action="agent.tool_denied",
            details={
                "capability_id": manifest.id,
                "method": action.method,
                "target": action.target,
                "code": exc.code,
                "reason": exc.message,
                "details": exc.details or {},
            },
        )
        return ActionHandlerResult(
            status="denied",
            error=f"{exc.code}: {exc.message}",
            result={
                "code": exc.code,
                "message": exc.message,
                "details": exc.details or {},
                "capability_id": manifest.id,
                "method": action.method,
            },
        )

    if job.status == "pending_approval":
        approval = context.db.scalars(
            select(ApprovalRequest)
            .where(ApprovalRequest.job_id == job.id)
            .order_by(ApprovalRequest.created_at.desc(), ApprovalRequest.id.desc())
            .limit(1)
        ).first()
        if approval is None:
            error = "Tool job is pending approval but no approval request exists"
            _audit_tool_event(
                context,
                action="agent.tool_failed",
                details={
                    "capability_id": manifest.id,
                    "method": action.method,
                    "job_id": job.id,
                    "error": error,
                },
            )
            return ActionHandlerResult(
                status="failed",
                error=error,
                result={"job_id": job.id, "job_status": job.status},
                tool_job_id=job.id,
            )
        _audit_tool_event(
            context,
            action="agent.tool_pending_approval",
            details={
                "capability_id": manifest.id,
                "method": action.method,
                "target": action.target,
                "port": action.port,
                "protocol": action.protocol,
                "job_id": job.id,
                "approval_id": approval.id,
            },
        )
        return ActionHandlerResult(
            status="awaiting_approval",
            result={
                "job_id": job.id,
                "job_status": job.status,
                "approval_id": approval.id,
                "capability_id": manifest.id,
                "method": job.method,
                "target": job.target,
                "port": job.port,
                "protocol": job.protocol,
            },
            tool_job_id=job.id,
            approval_request_id=approval.id,
        )

    if job.status == "succeeded":
        observation = build_tool_observation(
            context.db, job=job, project_id=context.campaign.project_id
        )
        _audit_tool_event(
            context,
            action="agent.tool_completed",
            details={
                "capability_id": manifest.id,
                "method": action.method,
                "job_id": job.id,
                "evidence_ids": [item.get("id") for item in observation["evidence"]],
                "asset_ids": observation["asset_ids"],
                "service_ids": observation["service_ids"],
                "finding_ids": observation["finding_ids"],
            },
        )
        return ActionHandlerResult(
            status="succeeded",
            result=observation,
            tool_job_id=job.id,
        )

    status = "denied" if job.status == "denied" else "failed"
    error = job.error or f"Tool job ended with status '{job.status}'"
    event_action = "agent.tool_denied" if status == "denied" else "agent.tool_failed"
    _audit_tool_event(
        context,
        action=event_action,
        details={
            "capability_id": manifest.id,
            "method": action.method,
            "target": action.target,
            "job_id": job.id,
            "job_status": job.status,
            "error": error,
        },
    )
    return ActionHandlerResult(
        status=status,
        result={
            "job_id": job.id,
            "job_status": job.status,
            "method": job.method,
            "target": job.target,
            "port": job.port,
            "protocol": job.protocol,
            "error_code": job.error,
        },
        error=error,
        tool_job_id=job.id,
    )

