"""Serializable contracts shared by the control plane and tool-runner."""

from __future__ import annotations

import base64
from typing import Any

from broski.db.models import AssessmentProject, AuthorizationRecord, ScopeRule
from broski.tools.base import (
    AssetObservation,
    FindingObservation,
    ServiceObservation,
    ToolResult,
)


def result_to_payload(result: ToolResult) -> dict[str, Any]:
    return {
        "summary": result.summary,
        "raw_output_b64": base64.b64encode(result.raw_output).decode("ascii"),
        "raw_filename": result.raw_filename,
        "evidence_kind": result.evidence_kind,
        "assets": [
            {"identifier": a.identifier, "kind": a.kind, "details": a.details}
            for a in result.assets
        ],
        "services": [
            {
                "port": s.port,
                "protocol": s.protocol,
                "name": s.name,
                "product": s.product,
                "version": s.version,
                "details": s.details,
            }
            for s in result.services
        ],
        "findings": [
            {
                "title": f.title,
                "description": f.description,
                "severity": f.severity,
                "cwe": f.cwe,
                "cve_refs": list(f.cve_refs),
                "cvss_score": f.cvss_score,
                "asset_identifier": f.asset_identifier,
                "port": f.port,
                "protocol": f.protocol,
                "service": f.service,
                "details": f.details,
            }
            for f in result.findings
        ],
    }


def result_from_payload(payload: dict[str, Any]) -> ToolResult:
    return ToolResult(
        summary=dict(payload.get("summary") or {}),
        raw_output=base64.b64decode(str(payload.get("raw_output_b64") or "")),
        raw_filename=str(payload.get("raw_filename") or "output.bin"),
        evidence_kind=str(payload.get("evidence_kind") or "tool_output"),
        assets=[
            AssetObservation(
                identifier=str(item.get("identifier") or ""),
                kind=str(item.get("kind") or "ip"),
                details=dict(item.get("details") or {}),
            )
            for item in payload.get("assets", [])
            if isinstance(item, dict)
        ],
        services=[
            ServiceObservation(
                port=int(item.get("port") or 0),
                protocol=str(item.get("protocol") or "tcp"),
                name=item.get("name"),
                product=item.get("product"),
                version=item.get("version"),
                details=dict(item.get("details") or {}),
            )
            for item in payload.get("services", [])
            if isinstance(item, dict)
        ],
        findings=[
            FindingObservation(
                title=str(item.get("title") or ""),
                description=str(item.get("description") or ""),
                severity=str(item.get("severity") or "info"),
                cwe=item.get("cwe"),
                cve_refs=list(item.get("cve_refs") or []),
                cvss_score=item.get("cvss_score"),
                asset_identifier=item.get("asset_identifier"),
                port=item.get("port"),
                protocol=item.get("protocol"),
                service=item.get("service"),
                details=dict(item.get("details") or {}),
            )
            for item in payload.get("findings", [])
            if isinstance(item, dict)
        ],
    )


def project_from_policy_snapshot(policy: dict[str, Any], *, project_id: str) -> AssessmentProject:
    project = AssessmentProject(
        id=project_id,
        name="tool-runner-job",
        status="active",
        restrictions=dict(policy.get("restrictions") or {}),
        exploitation_mode=str(policy.get("exploitation_mode") or "copilot"),
        default_recon_approval_policy=str(
            policy.get("recon_approval_policy") or "auto"
        ),
    )
    auth = policy.get("authorization")
    if isinstance(auth, dict):
        project.authorization = AuthorizationRecord(
            id=str(auth.get("id") or "runner-auth"),
            project_id=project_id,
            authorizer=str(auth.get("authorizer") or ""),
            approval_reference=str(auth.get("approval_reference") or ""),
            authorized_targets=list(auth.get("authorized_targets") or []),
        )
    else:
        project.authorization = None
    project.scope_rules = [
        ScopeRule(
            id=str(rule.get("id") or f"rule-{index}"),
            project_id=project_id,
            action=str(rule.get("action") or "allow"),
            target_type=str(rule.get("target_type") or "ip"),
            target_value=str(rule.get("target_value") or ""),
            ports=rule.get("ports"),
            protocols=rule.get("protocols"),
            methods=rule.get("methods"),
            max_rate_per_second=rule.get("max_rate_per_second"),
            max_concurrency=rule.get("max_concurrency"),
        )
        for index, rule in enumerate(policy.get("scope_rules") or [], start=1)
        if isinstance(rule, dict)
    ]
    return project


def policy_snapshot(project: Any) -> dict[str, Any]:
    auth = project.authorization
    return {
        "authorization": (
            {
                "id": auth.id,
                "authorizer": auth.authorizer,
                "approval_reference": auth.approval_reference,
                "authorized_targets": list(auth.authorized_targets or []),
            }
            if auth is not None
            else None
        ),
        "scope_rules": [
            {
                "id": rule.id,
                "action": rule.action,
                "target_type": rule.target_type,
                "target_value": rule.target_value,
                "ports": rule.ports,
                "protocols": rule.protocols,
                "methods": rule.methods,
                "max_rate_per_second": rule.max_rate_per_second,
                "max_concurrency": rule.max_concurrency,
            }
            for rule in (project.scope_rules or [])
        ],
        "restrictions": dict(project.restrictions or {}),
        "exploitation_mode": project.exploitation_mode,
        "recon_approval_policy": getattr(
            project, "recon_approval_policy", None
        )
        or getattr(project, "default_recon_approval_policy", "auto"),
    }
