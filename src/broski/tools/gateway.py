"""Tool gateway: the single path for job submission, policy recheck, and execution."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import shutil
from typing import Any, NoReturn

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.core.config import Settings
from broski.core.errors import BroskiError, ValidationError
from broski.db.models import ApprovalRequest, Finding, Job, utcnow
from broski.domain import jobs as job_service
from broski.domain import projects as project_service
from broski.domain import recon as recon_service
from broski.domain.assessments import effective_project
from broski.domain.audit import record_audit_event
from broski.domain.evidence import create_evidence
from broski.domain.inventory import upsert_asset, upsert_service
from broski.domain.policy import PolicyDecision, PolicyEngine
from broski.domain.scope import extract_host_port
from broski.tool_runner.contracts import policy_snapshot, result_from_payload
from broski.tools.adapters import get_adapter
from broski.tools.base import (
    FindingObservation,
    ToolContext,
    ToolExecutionError,
    ToolResult,
)

WORKER_ACTOR = "worker"

logger = logging.getLogger("broski.gateway")


def _normalized_host(target: str) -> str:
    raw_host, _ = extract_host_port(target)
    try:
        return str(ipaddress.ip_address(raw_host))
    except ValueError:
        return raw_host.strip().rstrip(".").encode("idna").decode("ascii").lower()


def _asset_kind(host: str) -> str:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return "domain"
    return "ip"


def _deny_submission(
    session: Session,
    *,
    actor_id: str,
    project_id: str,
    decision: PolicyDecision,
    port: int | None,
    protocol: str | None,
) -> NoReturn:
    record_audit_event(
        session,
        actor_id=actor_id,
        action="tool.request_denied",
        entity_type="project",
        entity_id=project_id,
        project_id=project_id,
        details={
            "method": decision.method,
            "target": decision.target,
            "port": port,
            "protocol": protocol,
            "code": decision.code,
            "reason": decision.reason,
            "risk_tier": decision.risk_tier,
            "resolved_ips": decision.resolved_ips,
        },
    )
    session.commit()
    raise BroskiError(
        f"Policy denied ({decision.code}): {decision.reason}",
        code="policy_denied",
        status_code=403,
        details=decision.model_dump(),
    )


def submit_tool_job(
    session: Session,
    *,
    settings: Settings,
    actor_id: str,
    project_id: str,
    method: str,
    target: str,
    port: int | None = None,
    protocol: str | None = None,
    parameters: dict[str, Any] | None = None,
    execute_sync: bool = False,
) -> Job:
    project = project_service.get_project(session, project_id)
    method_key = method.strip().lower()
    engine = PolicyEngine()
    decision = engine.evaluate_target(
        project, target=target, method=method_key, port=port, protocol=protocol
    )
    if not decision.allowed:
        _deny_submission(
            session,
            actor_id=actor_id,
            project_id=project.id,
            decision=decision,
            port=port,
            protocol=protocol,
        )

    jobs_used = job_service.count_project_jobs(session, project_id=project.id)
    budget_decision = engine.check_budget(project, steps_used=jobs_used)
    if not budget_decision.allowed:
        denied = PolicyDecision(
            allowed=False,
            code=budget_decision.code,
            reason=budget_decision.reason,
            target=target,
            method=method_key,
            resolved_ips=decision.resolved_ips,
            risk_tier=decision.risk_tier,
        )
        _deny_submission(
            session,
            actor_id=actor_id,
            project_id=project.id,
            decision=denied,
            port=port,
            protocol=protocol,
        )

    adapter = get_adapter(method_key)
    if adapter is None:
        denied = PolicyDecision(
            allowed=False,
            code="adapter_unavailable",
            reason=f"No adapter is registered for method '{method_key}'",
            target=target,
            method=method_key,
            resolved_ips=decision.resolved_ips,
            risk_tier=decision.risk_tier,
        )
        _deny_submission(
            session,
            actor_id=actor_id,
            project_id=project.id,
            decision=denied,
            port=port,
            protocol=protocol,
        )

    try:
        normalized_parameters = adapter.validate_parameters(dict(parameters or {}))
        if method_key == "exploit_poc":
            from broski.domain import exploitation as exploitation_service

            exploitation_service.authorize_exploit_submission(
                session,
                project=project,
                target=target,
                port=port,
                protocol=protocol,
                parameters=normalized_parameters,
            )
    except ValidationError as exc:
        record_audit_event(
            session,
            actor_id=actor_id,
            action="tool.request_rejected",
            entity_type="project",
            entity_id=project.id,
            project_id=project.id,
            details={
                "method": method_key,
                "target": target,
                "code": exc.code,
                "reason": exc.message,
            },
        )
        session.commit()
        raise

    if decision.requires_approval:
        status = "pending_approval"
    elif execute_sync:
        status = "running"
    else:
        status = "queued"
    job = Job(
        project_id=project.id,
        method=method_key,
        target=target,
        port=port,
        protocol=protocol,
        parameters=normalized_parameters,
        status=status,
        risk_tier=decision.risk_tier,
        requires_approval=decision.requires_approval,
        limits=decision.limits,
        requested_by=actor_id,
        started_at=utcnow() if status == "running" else None,
    )
    session.add(job)
    session.flush()

    approval: ApprovalRequest | None = None
    if decision.requires_approval:
        approval = ApprovalRequest(
            job_id=job.id,
            project_id=project.id,
            status="pending",
            requested_by=actor_id,
            action=method_key,
            requesting_agent=actor_id,
        )
        session.add(approval)
        session.flush()

    record_audit_event(
        session,
        actor_id=actor_id,
        action="job.submitted",
        entity_type="job",
        entity_id=job.id,
        project_id=project.id,
        after=job_service.job_snapshot(job),
        details={
            "policy_code": decision.code,
            "resolved_ips": decision.resolved_ips,
            "risk_tier": decision.risk_tier,
            "requires_approval": decision.requires_approval,
        },
    )
    if approval is not None:
        record_audit_event(
            session,
            actor_id=actor_id,
            action="approval.requested",
            entity_type="approval",
            entity_id=approval.id,
            project_id=project.id,
            after=job_service.approval_snapshot(approval),
            details={"job_id": job.id, "method": method_key, "target": target},
        )
    if job.status == "running":
        record_audit_event(
            session,
            actor_id=actor_id,
            action="job.started",
            entity_type="job",
            entity_id=job.id,
            project_id=project.id,
            after=job_service.job_snapshot(job),
        )
    session.commit()
    if job.status == "running":
        return execute_job(session, settings=settings, job_id=job.id)
    return job_service.get_job(session, job.id)


def _mark_denied(
    session: Session,
    *,
    job: Job,
    decision: PolicyDecision,
    prefix: str,
    action: str,
) -> None:
    job.status = "denied"
    job.error = f"{prefix}: {decision.code}: {decision.reason}"[:2000]
    job.finished_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=WORKER_ACTOR,
        action=action,
        entity_type="job",
        entity_id=job.id,
        project_id=job.project_id,
        after=job_service.job_snapshot(job),
        details={
            "code": decision.code,
            "reason": decision.reason,
            "resolved_ips": decision.resolved_ips,
        },
    )
    session.commit()


def _mark_failed(session: Session, *, job: Job, error: str) -> None:
    job.status = "failed"
    job.error = error[:2000]
    job.finished_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=WORKER_ACTOR,
        action="job.failed",
        entity_type="job",
        entity_id=job.id,
        project_id=job.project_id,
        after=job_service.job_snapshot(job),
        details={"error": job.error},
    )
    session.commit()


_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _live_finding_fingerprint(
    observation: FindingObservation, asset_identifier: str | None
) -> str:
    parts = [
        observation.title.lower(),
        (observation.cwe or "").lower(),
        "|".join(sorted(observation.cve_refs)),
        (asset_identifier or "").lower(),
        str(observation.port or ""),
        (observation.protocol or "").lower(),
        (observation.service or "").lower(),
    ]
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def _persist_live_findings(
    session: Session,
    *,
    project_id: str,
    job: Job,
    context: ToolContext,
    asset: Any,
    evidence_id: str,
    observations: list[FindingObservation],
) -> list[str]:
    finding_ids: list[str] = []
    for observation in observations:
        identifier = asset.identifier
        fingerprint = _live_finding_fingerprint(observation, identifier)
        existing = session.scalars(
            select(Finding).where(
                Finding.project_id == project_id,
                Finding.dedupe_fingerprint == fingerprint,
            )
        ).first()
        if existing is not None:
            evidence_ids = list(existing.evidence_ids or [])
            if evidence_id not in evidence_ids:
                evidence_ids.append(evidence_id)
            existing.evidence_ids = evidence_ids
            existing.cve_refs = sorted(
                set(existing.cve_refs or []) | set(observation.cve_refs)
            )
            if _SEVERITY_ORDER.get(observation.severity, 0) > _SEVERITY_ORDER.get(
                existing.severity, 0
            ):
                existing.severity = observation.severity
            if observation.cvss_score is not None and (
                existing.cvss_score is None
                or observation.cvss_score > existing.cvss_score
            ):
                existing.cvss_score = observation.cvss_score
            if observation.cwe and not existing.cwe:
                existing.cwe = observation.cwe
            if not existing.description and observation.description:
                existing.description = observation.description
            details = dict(existing.details or {})
            details.setdefault("conflicts", [])
            sources = list(
                details.get("sources") or [existing.source_name or existing.source]
            )
            if context.method not in sources:
                sources.append(context.method)
            details["sources"] = sources
            live_matches = list(details.get("live_matches") or [])
            live_matches.append(observation.details)
            details["live_matches"] = live_matches
            existing.details = details
            existing.dedupe_count += 1
            existing.updated_at = utcnow()
            session.flush()
            record_audit_event(
                session,
                actor_id=WORKER_ACTOR,
                action="finding.deduplicated",
                entity_type="finding",
                entity_id=existing.id,
                project_id=project_id,
                details={
                    "source": context.method,
                    "job_id": job.id,
                    "fingerprint": fingerprint,
                },
            )
            finding_ids.append(existing.id)
            continue

        details = dict(observation.details or {})
        details["conflicts"] = list(details.get("conflicts") or [])
        details["sources"] = [context.method]
        details["live_matches"] = [observation.details]
        details["job_id"] = job.id
        finding = Finding(
            project_id=project_id,
            title=observation.title[:500],
            description=observation.description[:10000],
            severity=observation.severity,
            cwe=observation.cwe,
            cve_refs=sorted(set(observation.cve_refs)),
            cvss_score=observation.cvss_score,
            cvss_vector=None,
            asset_id=asset.id,
            asset_identifier=identifier,
            port=observation.port,
            protocol=observation.protocol,
            service=observation.service,
            source="live",
            source_name=context.method,
            evidence_ids=[evidence_id],
            validation_status="unverified",
            dedupe_fingerprint=fingerprint,
            dedupe_count=1,
            details=details,
        )
        session.add(finding)
        session.flush()
        record_audit_event(
            session,
            actor_id=WORKER_ACTOR,
            action="finding.created",
            entity_type="finding",
            entity_id=finding.id,
            project_id=project_id,
            details={
                "title": finding.title,
                "severity": finding.severity,
                "source": context.method,
                "fingerprint": fingerprint,
                "job_id": job.id,
            },
        )
        finding_ids.append(finding.id)
    return sorted(set(finding_ids))


def _persist_result(
    session: Session,
    *,
    settings: Settings,
    job: Job,
    context: ToolContext,
    result: ToolResult,
) -> None:
    evidence = create_evidence(
        session,
        project_id=context.project_id,
        job_id=job.id,
        kind=result.evidence_kind,
        filename=result.raw_filename,
        content=result.raw_output,
        data_dir=settings.app.data_dir,
        details=result.summary,
    )

    asset_ids: list[str] = []
    asset_by_identifier = {}
    for observation in result.assets:
        asset = upsert_asset(
            session,
            project_id=context.project_id,
            identifier=observation.identifier,
            kind=observation.kind,
            details=observation.details,
        )
        asset_by_identifier[observation.identifier] = asset
        asset_ids.append(asset.id)

    target_asset = asset_by_identifier.get(context.host)
    if target_asset is None:
        target_asset = upsert_asset(
            session,
            project_id=context.project_id,
            identifier=context.host,
            kind=_asset_kind(context.host),
            details={"resolved_ips": context.resolved_ips},
        )
        asset_ids.append(target_asset.id)

    service_ids: list[str] = []
    for service_observation in result.services:
        service = upsert_service(
            session,
            project_id=context.project_id,
            asset_id=target_asset.id,
            port=service_observation.port,
            protocol=service_observation.protocol,
            name=service_observation.name,
            product=service_observation.product,
            version=service_observation.version,
            details=service_observation.details,
        )
        service_ids.append(service.id)

    unique_asset_ids = sorted(set(asset_ids))
    unique_service_ids = sorted(set(service_ids))
    unique_finding_ids = _persist_live_findings(
        session,
        project_id=context.project_id,
        job=job,
        context=context,
        asset=target_asset,
        evidence_id=evidence.id,
        observations=result.findings,
    )
    job.result_summary = {
        "summary": result.summary,
        "evidence": [
            {
                "id": evidence.id,
                "kind": evidence.kind,
                "filename": evidence.filename,
                "sha256": evidence.sha256,
            }
        ],
        "asset_ids": unique_asset_ids,
        "service_ids": unique_service_ids,
        "finding_ids": unique_finding_ids,
    }
    job.status = "succeeded"
    job.error = None
    job.finished_at = utcnow()
    session.flush()
    recon_endpoints = recon_service.record_job_recon_result(
        session,
        project_id=context.project_id,
        job=job,
        summary=result.summary,
        evidence_id=evidence.id,
    )
    if recon_endpoints:
        job.result_summary = {
            **job.result_summary,
            "endpoint_ids": [endpoint.id for endpoint in recon_endpoints],
        }
    session.flush()
    record_audit_event(
        session,
        actor_id=WORKER_ACTOR,
        action="job.succeeded",
        entity_type="job",
        entity_id=job.id,
        project_id=job.project_id,
        after=job_service.job_snapshot(job),
        details={
            "method": job.method,
            "target": job.target,
            "port": job.port,
            "protocol": job.protocol,
            "evidence_ids": [evidence.id],
            "evidence_sha256": evidence.sha256,
            "asset_ids": unique_asset_ids,
            "service_ids": unique_service_ids,
            "finding_ids": unique_finding_ids,
        },
    )
    session.commit()


def _sync_exploit_outcome(session: Session, job: Job) -> None:
    if job.method != "exploit_poc":
        return
    from broski.domain import exploitation as exploitation_service

    try:
        exploitation_service.sync_exploitation_outcome_from_job(session, job_id=job.id)
    except Exception:
        logger.exception("Could not sync exploitation outcome for job %s", job.id)
        session.rollback()



def _execute_remote_tool(
    settings: Settings,
    *,
    job: Job,
    project: Any,
    decision: PolicyDecision,
    host: str,
    assessment_id: str,
) -> ToolResult:
    manager_url = (settings.tool_runner.manager_url or "").rstrip("/")
    direct_url = (settings.tool_runner.url or "").rstrip("/")
    url = (manager_url or direct_url) + "/execute"
    headers = {"Content-Type": "application/json"}
    if manager_url:
        manager_token = os.environ.get(
            settings.tool_runner.manager_token_env or ""
        )
        if manager_token:
            headers["X-Runner-Manager-Token"] = manager_token
    else:
        token = os.environ.get(settings.tool_runner.token_env or "")
        if token:
            headers["X-Tool-Runner-Token"] = token
    effective = effective_project(project)
    payload = {
        "assessment_id": assessment_id,
        "job_id": job.id,
        "project_id": job.project_id,
        "method": job.method,
        "target": job.target,
        "host": host,
        "resolved_ips": list(decision.resolved_ips),
        "port": job.port,
        "protocol": job.protocol,
        "parameters": dict(job.parameters or {}),
        "limits": dict(job.limits or {}),
        "policy": policy_snapshot(effective),
    }
    try:
        response = httpx.post(
            url,
            json=payload,
            headers=headers,
            timeout=settings.tool_runner.timeout_seconds,
        )
        response.raise_for_status()
        body = response.json()
    except Exception as exc:
        raise ToolExecutionError(
            f"tool-runner request failed ({url}): {type(exc).__name__}: {exc}"
        ) from exc
    if not isinstance(body, dict) or body.get("status") != "succeeded":
        error = body.get("error") if isinstance(body, dict) else "invalid response"
        raise ToolExecutionError(f"tool-runner failed: {error}")
    raw_result = body.get("result")
    if not isinstance(raw_result, dict):
        raise ToolExecutionError("tool-runner returned no result payload")
    return result_from_payload(raw_result)

def execute_job(
    session: Session,
    *,
    settings: Settings,
    job_id: str,
    actor_id: str = WORKER_ACTOR,
) -> Job:
    job = job_service.get_job(session, job_id)
    project = project_service.get_project(session, job.project_id)
    engine = PolicyEngine()
    decision = engine.evaluate_target(
        project,
        target=job.target,
        method=job.method,
        port=job.port,
        protocol=job.protocol,
    )
    if not decision.allowed:
        _mark_denied(
            session,
            job=job,
            decision=decision,
            prefix="Execution policy recheck denied",
            action="job.policy_recheck_denied",
        )
        _sync_exploit_outcome(session, job)
        return job_service.get_job(session, job.id)

    requires_approval = job.requires_approval or decision.requires_approval
    if requires_approval and not any(
        approval.status == "approved" for approval in job.approvals
    ):
        approval_denied = PolicyDecision(
            allowed=False,
            code="approval_missing",
            reason="Job requires an approved approval request before execution",
            target=job.target,
            method=job.method,
            resolved_ips=decision.resolved_ips,
            risk_tier=decision.risk_tier,
        )
        _mark_denied(
            session,
            job=job,
            decision=approval_denied,
            prefix="Execution policy recheck denied",
            action="job.policy_recheck_denied",
        )
        _sync_exploit_outcome(session, job)
        return job_service.get_job(session, job.id)

    if job.method == "exploit_poc":
        from broski.domain import exploitation as exploitation_service

        try:
            exploitation_service.authorize_exploit_execution(
                session, project=project, job=job
            )
        except ValidationError as exc:
            exploit_denied = PolicyDecision(
                allowed=False,
                code=exc.code,
                reason=exc.message,
                target=job.target,
                method=job.method,
                resolved_ips=decision.resolved_ips,
                risk_tier=decision.risk_tier,
            )
            _mark_denied(
                session,
                job=job,
                decision=exploit_denied,
                prefix="Exploitation gate denied",
                action="job.policy_recheck_denied",
            )
            _sync_exploit_outcome(session, job)
            return job_service.get_job(session, job.id)

    adapter = get_adapter(job.method)
    if adapter is None:
        _mark_failed(session, job=job, error=f"No adapter registered for '{job.method}'")
        _sync_exploit_outcome(session, job)
        return job_service.get_job(session, job.id)

    host = _normalized_host(job.target)
    remote_tool_runner = bool(
        settings.tool_runner.url or settings.tool_runner.manager_url
    )
    workspace = (settings.app.data_dir / "tmp" / "jobs" / job.id).resolve()
    if not remote_tool_runner:
        workspace.mkdir(parents=True, exist_ok=True)
    context = ToolContext(
        job_id=job.id,
        project_id=project.id,
        method=job.method,
        target=job.target,
        host=host,
        resolved_ips=decision.resolved_ips,
        port=job.port,
        protocol=job.protocol,
        parameters=dict(job.parameters or {}),
        limits=dict(job.limits or {}),
        workspace=workspace,
        data_dir=settings.app.data_dir,
        settings=settings.tools,
        policy_engine=engine,
        project=project,
    )

    try:
        if remote_tool_runner:
            result = _execute_remote_tool(
                settings,
                job=job,
                project=project,
                decision=decision,
                host=host,
                assessment_id=job.assessment_id,
            )
        else:
            result = adapter.execute(context)
        _persist_result(session, settings=settings, job=job, context=context, result=result)
    except Exception as exc:
        session.rollback()
        failed_job = job_service.get_job(session, job.id)
        _mark_failed(session, job=failed_job, error=f"{type(exc).__name__}: {exc}")
    finally:
        if not remote_tool_runner:
            shutil.rmtree(workspace, ignore_errors=True)

    _sync_exploit_outcome(session, job)
    return job_service.get_job(session, job.id)
