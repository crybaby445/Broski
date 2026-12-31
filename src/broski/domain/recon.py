"""Structured reconnaissance inventory: endpoints, coverage, gaps, correlation."""

from __future__ import annotations

from collections import Counter
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.db.models import (
    AssessmentProject,
    Job,
    ReconCoverage,
    ReconEndpoint,
    ReconLead,
    utcnow,
)
from broski.domain import inventory as inventory_service
from broski.domain.assessments import effective_project
from broski.domain.policy import ALLOWED_AUTHORIZED_METHODS


def list_endpoints(session: Session, *, project_id: str) -> list[ReconEndpoint]:
    return list(
        session.scalars(
            select(ReconEndpoint)
            .where(ReconEndpoint.project_id == project_id)
            .order_by(ReconEndpoint.url)
        )
    )


def list_coverage(session: Session, *, project_id: str) -> list[ReconCoverage]:
    return list(
        session.scalars(
            select(ReconCoverage)
            .where(ReconCoverage.project_id == project_id)
            .order_by(ReconCoverage.method, ReconCoverage.target)
        )
    )


def list_leads(session: Session, *, project_id: str) -> list[ReconLead]:
    return list(
        session.scalars(
            select(ReconLead).where(ReconLead.project_id == project_id).order_by(ReconLead.value)
        )
    )


def upsert_lead(
    session: Session,
    *,
    project_id: str,
    kind: str,
    value: str,
    source: str | None = None,
    evidence_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> ReconLead:
    normalized = value.strip().lower().rstrip(".")
    lead = session.scalars(
        select(ReconLead).where(
            ReconLead.project_id == project_id,
            ReconLead.kind == kind,
            ReconLead.value == normalized,
        )
    ).first()
    now = utcnow()
    if lead is None:
        lead = ReconLead(
            project_id=project_id,
            kind=kind,
            value=normalized,
            source=source,
            status="lead",
            evidence_ids=[evidence_id] if evidence_id else [],
            details=details or {},
            first_seen=now,
            last_seen=now,
        )
        session.add(lead)
        session.flush()
        return lead
    lead.last_seen = now
    if source:
        lead.source = source
    if evidence_id and evidence_id not in (lead.evidence_ids or []):
        lead.evidence_ids = [*(lead.evidence_ids or []), evidence_id]
    if details:
        lead.details = {**(lead.details or {}), **details}
    session.flush()
    return lead


def link_coverage_to_loop(
    session: Session,
    *,
    project_id: str,
    method: str,
    target: str,
    port: int | None,
    protocol: str | None,
    loop_run_id: str,
    job_id: str | None = None,
) -> ReconCoverage | None:
    coverage = session.scalars(
        select(ReconCoverage).where(
            ReconCoverage.project_id == project_id,
            ReconCoverage.method == method.lower(),
            ReconCoverage.target == target,
            ReconCoverage.port == port,
            ReconCoverage.protocol == protocol,
        )
    ).first()
    if coverage is None:
        if not job_id:
            return None
        coverage = ReconCoverage(
            project_id=project_id,
            method=method.lower(),
            target=target,
            port=port,
            protocol=protocol,
            status="attempted",
            job_id=job_id,
            loop_run_id=loop_run_id,
            result_count=0,
            details={},
            first_seen=utcnow(),
            last_seen=utcnow(),
        )
        session.add(coverage)
    else:
        if job_id:
            coverage.job_id = job_id
        coverage.loop_run_id = loop_run_id
    session.flush()
    return coverage


def upsert_endpoint(
    session: Session,
    *,
    project_id: str,
    url: str,
    asset_id: str | None = None,
    path: str | None = None,
    status_code: int | None = None,
    title: str | None = None,
    content_type: str | None = None,
    technology: list[str] | None = None,
    source: str | None = None,
    evidence_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> ReconEndpoint:
    normalized = url.strip()
    if path is None:
        parsed = urlsplit(normalized)
        path = parsed.path or "/"
    endpoint = session.scalars(
        select(ReconEndpoint).where(
            ReconEndpoint.project_id == project_id,
            ReconEndpoint.url == normalized,
        )
    ).first()
    now = utcnow()
    if endpoint is None:
        endpoint = ReconEndpoint(
            project_id=project_id,
            asset_id=asset_id,
            url=normalized,
            path=path,
            status_code=status_code,
            title=title,
            content_type=content_type,
            technology=list(technology or []),
            source=source,
            evidence_ids=[evidence_id] if evidence_id else [],
            details=details or {},
            first_seen=now,
            last_seen=now,
        )
        session.add(endpoint)
        session.flush()
        return endpoint
    endpoint.last_seen = now
    if asset_id and not endpoint.asset_id:
        endpoint.asset_id = asset_id
    if status_code is not None:
        endpoint.status_code = status_code
    if title:
        endpoint.title = title
    if content_type:
        endpoint.content_type = content_type
    if technology:
        merged_tech = list(dict.fromkeys([*(endpoint.technology or []), *technology]))
        endpoint.technology = merged_tech
    if source:
        endpoint.source = source
    if evidence_id and evidence_id not in (endpoint.evidence_ids or []):
        endpoint.evidence_ids = [*(endpoint.evidence_ids or []), evidence_id]
    if details:
        endpoint.details = {**(endpoint.details or {}), **details}
    session.flush()
    return endpoint


def record_coverage(
    session: Session,
    *,
    project_id: str,
    method: str,
    target: str,
    port: int | None = None,
    protocol: str | None = None,
    status: str = "attempted",
    job_id: str | None = None,
    loop_run_id: str | None = None,
    result_count: int = 0,
    details: dict[str, Any] | None = None,
) -> ReconCoverage:
    rows = list(
        session.scalars(
            select(ReconCoverage).where(
                ReconCoverage.project_id == project_id,
                ReconCoverage.method == method.lower(),
                ReconCoverage.target == target,
                ReconCoverage.port == port,
                ReconCoverage.protocol == protocol,
            )
        )
    )
    coverage = rows[0] if rows else None
    now = utcnow()
    if coverage is None:
        coverage = ReconCoverage(
            project_id=project_id,
            method=method.lower(),
            target=target,
            port=port,
            protocol=protocol,
            status=status,
            job_id=job_id,
            loop_run_id=loop_run_id,
            result_count=result_count,
            details=details or {},
            first_seen=now,
            last_seen=now,
        )
        session.add(coverage)
        session.flush()
        return coverage
    coverage.last_seen = now
    coverage.status = status
    if job_id:
        coverage.job_id = job_id
    if loop_run_id:
        coverage.loop_run_id = loop_run_id
    coverage.result_count = result_count
    if details:
        coverage.details = {**(coverage.details or {}), **details}
    session.flush()
    return coverage


def _as_status_code(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def _as_technology(item: dict[str, Any]) -> list[str]:
    result: list[str] = []
    for key in ("tech", "technologies", "technology"):
        value = item.get(key)
        if isinstance(value, list):
            result.extend(str(v) for v in value if isinstance(v, str) and v.strip())
        elif isinstance(value, str) and value.strip():
            result.extend(part.strip() for part in value.split(",") if part.strip())
    webserver = item.get("webserver")
    if isinstance(webserver, str) and webserver.strip():
        result.append(webserver.strip())
    return list(dict.fromkeys(result))


def extract_endpoints(summary: dict[str, Any]) -> list[dict[str, Any]]:
    extracted: list[dict[str, Any]] = []
    seen: set[str] = set()
    for key in ("endpoints", "discovered", "results", "links", "findings"):
        items = summary.get(key)
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            if key == "findings":
                path = item.get("path")
                if not isinstance(path, str) or not path.startswith("/"):
                    continue
            url = item.get("url") or item.get("endpoint")
            if not isinstance(url, str) or not url.strip().startswith(("http://", "https://")):
                path = item.get("path")
                base = item.get("target_url") or summary.get("target_url")
                if isinstance(path, str) and isinstance(base, str):
                    url = f"{base.rstrip('/')}/{path.lstrip('/')}"
            if not isinstance(url, str) or url in seen:
                continue
            seen.add(url)
            extracted.append(
                {
                    "url": url,
                    "path": urlsplit(url).path or "/",
                    "status_code": _as_status_code(item.get("status_code", item.get("status"))),
                    "title": item.get("title") if isinstance(item.get("title"), str) else None,
                    "content_type": (
                        item.get("content_type")
                        if isinstance(item.get("content_type"), str)
                        else None
                    ),
                    "technology": _as_technology(item),
                    "details": {
                        k: v
                        for k, v in item.items()
                        if k
                        not in {
                            "url",
                            "endpoint",
                            "path",
                            "status",
                            "status_code",
                            "title",
                            "content_type",
                            "tech",
                            "technologies",
                            "technology",
                            "webserver",
                        }
                    },
                }
            )
    return extracted


def _maybe_propose_discovered_target(
    session: Session,
    *,
    project_id: str,
    host: str,
    job: Job,
    evidence_id: str,
) -> None:
    """Queue an approval-gated scope expansion request for an out-of-scope discovered host."""
    from broski.domain import target_requests as target_requests_service

    try:
        target_requests_service.propose_if_out_of_scope(
            session,
            actor_id=f"recon:{job.method}",
            project_id=project_id,
            target=host,
            port=job.port,
            protocol=job.protocol,
            rationale=f"Discovered by {job.method} during recon job {job.id}",
            evidence_ids=[evidence_id],
        )
    except Exception:
        session.rollback()


def record_job_recon_result(
    session: Session,
    *,
    project_id: str,
    job: Job,
    summary: dict[str, Any],
    evidence_id: str,
) -> list[ReconEndpoint]:
    assets = inventory_service.list_assets(session, project_id=project_id)
    asset_by_identifier = {asset.identifier: asset for asset in assets}
    target_asset = asset_by_identifier.get(job.target)
    extracted = extract_endpoints(summary)
    endpoints: list[ReconEndpoint] = []
    for item in extracted:
        endpoints.append(
            upsert_endpoint(
                session,
                project_id=project_id,
                url=item["url"],
                asset_id=target_asset.id if target_asset else None,
                path=item["path"],
                status_code=item["status_code"],
                title=item["title"],
                content_type=item["content_type"],
                technology=item["technology"],
                source=job.method,
                evidence_id=evidence_id,
                details=item["details"],
            )
        )
    endpoint_hosts = {
        str(urlsplit(item["url"]).hostname or "").strip()
        for item in extracted
        if urlsplit(item["url"]).hostname
    }
    for endpoint_host in sorted(endpoint_hosts):
        if endpoint_host.lower() != job.target.lower():
            _maybe_propose_discovered_target(
                session,
                project_id=project_id,
                host=endpoint_host,
                job=job,
                evidence_id=evidence_id,
            )
    result_count = 0
    for key in ("discovered_count", "result_count", "subdomain_count"):
        value = summary.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            result_count = max(result_count, value)
    if result_count == 0:
        result_count = len(extracted)
    subdomains = summary.get("subdomains")
    if isinstance(subdomains, list):
        for item in subdomains:
            host = item.get("host") if isinstance(item, dict) else item
            if not isinstance(host, str) or not host.strip():
                continue
            upsert_lead(
                session,
                project_id=project_id,
                kind="subdomain",
                value=host,
                source=job.method,
                evidence_id=evidence_id,
                details=item if isinstance(item, dict) else {},
            )
            _maybe_propose_discovered_target(
                session,
                project_id=project_id,
                host=host,
                job=job,
                evidence_id=evidence_id,
            )
    record_coverage(
        session,
        project_id=project_id,
        method=job.method,
        target=job.target,
        port=job.port,
        protocol=job.protocol,
        status="succeeded",
        job_id=job.id,
        result_count=result_count,
        details={
            "endpoint_count": len(endpoints),
            "job_status": job.status,
        },
    )
    return endpoints


def permitted_methods(project: AssessmentProject) -> list[str]:
    project = effective_project(project)  # type: ignore[assignment]
    if project.authorization is None:
        return []
    allow_rules = [rule for rule in project.scope_rules if rule.action == "allow"]
    if not allow_rules:
        return []
    methods: set[str] = set()
    for rule in allow_rules:
        if rule.methods:
            methods.update(method.lower() for method in rule.methods)
        else:
            methods.update(ALLOWED_AUTHORIZED_METHODS)
    denied = (project.restrictions or {}).get("denied_methods")
    if isinstance(denied, list):
        methods -= {str(method).lower() for method in denied}
    return sorted(methods)


def scan_roots(session: Session, project: AssessmentProject) -> list[dict[str, Any]]:
    project = effective_project(project)  # type: ignore[assignment]
    roots: list[dict[str, Any]] = []
    if project.authorization is None:
        return roots
    allowed_methods = permitted_methods(project)
    for rule in project.scope_rules:
        if rule.action != "allow":
            continue
        roots.append(
            {
                "target_type": rule.target_type,
                "target_value": rule.target_value,
                "ports": list(rule.ports or []),
                "protocols": list(rule.protocols or []),
                "methods": ([m.lower() for m in rule.methods] if rule.methods else allowed_methods),
            }
        )
    return roots


def recon_snapshot(session: Session, project: AssessmentProject) -> dict[str, Any]:
    project = effective_project(project)  # type: ignore[assignment]
    assets = inventory_service.list_assets(session, project_id=project.id)
    services = inventory_service.list_services(session, project_id=project.id)
    endpoints = list_endpoints(session, project_id=project.id)
    coverage = list_coverage(session, project_id=project.id)
    leads = list_leads(session, project_id=project.id)
    coverage_by_method = Counter(item.method for item in coverage)
    return {
        "project_id": project.id,
        "authorization_present": project.authorization is not None,
        "allowed_methods": permitted_methods(project),
        "scan_roots": scan_roots(session, project),
        "asset_count": len(assets),
        "service_count": len(services),
        "endpoint_count": len(endpoints),
        "coverage_count": len(coverage),
        "lead_count": len(leads),
        "coverage_by_method": dict(sorted(coverage_by_method.items())),
        "leads": [
            {
                "id": lead.id,
                "kind": lead.kind,
                "value": lead.value,
                "source": lead.source,
                "status": lead.status,
            }
            for lead in leads[:100]
        ],
        "assets": [
            {
                "id": asset.id,
                "identifier": asset.identifier,
                "kind": asset.kind,
                "details": asset.details or {},
            }
            for asset in assets
        ],
        "services": [
            {
                "id": service.id,
                "asset_id": service.asset_id,
                "port": service.port,
                "protocol": service.protocol,
                "name": service.name,
                "product": service.product,
                "version": service.version,
            }
            for service in services
        ],
    }


def recon_planning_context(session: Session, project: AssessmentProject) -> dict[str, Any]:
    project = effective_project(project)  # type: ignore[assignment]
    snapshot = recon_snapshot(session, project)
    endpoints = list_endpoints(session, project_id=project.id)
    return {
        "authorization_present": snapshot["authorization_present"],
        "allowed_methods": snapshot["allowed_methods"],
        "scan_roots": snapshot["scan_roots"],
        "asset_count": snapshot["asset_count"],
        "service_count": snapshot["service_count"],
        "endpoint_count": snapshot["endpoint_count"],
        "coverage_count": snapshot["coverage_count"],
        "lead_count": snapshot["lead_count"],
        "coverage_by_method": snapshot["coverage_by_method"],
        "assets": snapshot["assets"][:50],
        "services": snapshot["services"][:100],
        "endpoints": [
            {
                "url": endpoint.url,
                "path": endpoint.path,
                "status_code": endpoint.status_code,
                "title": endpoint.title,
                "content_type": endpoint.content_type,
                "technology": endpoint.technology,
                "source": endpoint.source,
            }
            for endpoint in endpoints[:100]
        ],
        "leads": snapshot["leads"][:100],
        "gaps": derive_recon_gaps(session, project),
    }


def derive_recon_gaps(session: Session, project: AssessmentProject) -> list[dict[str, Any]]:
    project = effective_project(project)  # type: ignore[assignment]
    snapshot = recon_snapshot(session, project)
    endpoints = list_endpoints(session, project_id=project.id)
    gaps: list[dict[str, Any]] = []
    if not snapshot["authorization_present"]:
        gaps.append(
            {
                "code": "missing_authorization",
                "severity": "high",
                "message": "No authorization record exists; active recon is blocked.",
            }
        )
    if not snapshot["scan_roots"]:
        gaps.append(
            {
                "code": "no_scope_roots",
                "severity": "high",
                "message": "No allow scope rules exist to seed reconnaissance.",
            }
        )
    if snapshot["asset_count"] == 0 and snapshot["authorization_present"]:
        gaps.append(
            {
                "code": "no_assets",
                "severity": "medium",
                "message": "No assets have been discovered or imported yet.",
            }
        )
    domains = [asset for asset in snapshot["assets"] if asset["kind"] == "domain"]
    if domains and "dns_lookup" not in snapshot["coverage_by_method"]:
        gaps.append(
            {
                "code": "dns_coverage_missing",
                "severity": "medium",
                "message": "Domain assets exist but no dns_lookup coverage is recorded.",
            }
        )
    if snapshot["service_count"]:
        web_services_missing_identity = [
            service
            for service in snapshot["services"]
            if (service.get("name") or "").lower().startswith("http")
            and (not service.get("product") or not service.get("version"))
        ]
        if web_services_missing_identity:
            gaps.append(
                {
                    "code": "service_identity_unconfirmed",
                    "severity": "medium",
                    "service_ids": [str(item.get("id")) for item in web_services_missing_identity],
                    "targets": [
                        {
                            "asset_id": item.get("asset_id"),
                            "port": item.get("port"),
                            "protocol": item.get("protocol"),
                            "product": item.get("product"),
                            "version": item.get("version"),
                        }
                        for item in web_services_missing_identity[:20]
                    ],
                    "message": (
                        "Web service product/version is unconfirmed; run a deterministic "
                        "metadata probe before version-specific CVE research."
                    ),
                }
            )
    if snapshot["asset_count"] and snapshot["service_count"] == 0:
        gaps.append(
            {
                "code": "service_coverage_missing",
                "severity": "medium",
                "message": "Assets exist but no services/ports are recorded.",
            }
        )
    if snapshot["service_count"] and snapshot["endpoint_count"] == 0:
        gaps.append(
            {
                "code": "endpoint_coverage_missing",
                "severity": "medium",
                "message": "Services exist but no web endpoints have been recorded.",
            }
        )
    endpoints_without_evidence = [
        endpoint.id for endpoint in endpoints if not (endpoint.evidence_ids or [])
    ]
    if endpoints_without_evidence:
        gaps.append(
            {
                "code": "endpoint_evidence_missing",
                "severity": "low",
                "message": "Some endpoints have no supporting evidence references.",
                "endpoint_ids": endpoints_without_evidence,
            }
        )
    failed_jobs = list(
        session.scalars(
            select(Job).where(
                Job.project_id == project.id,
                Job.status == "failed",
            )
        )
    )
    if failed_jobs:
        gaps.append(
            {
                "code": "tool_failures",
                "severity": "medium",
                "count": len(failed_jobs),
                "methods": sorted({job.method for job in failed_jobs}),
                "message": (
                    "Some recon tool jobs failed; inspect job errors before treating "
                    "coverage as complete."
                ),
            }
        )
    for method in snapshot["allowed_methods"]:
        if method not in snapshot["coverage_by_method"]:
            gaps.append(
                {
                    "code": "method_not_attempted",
                    "severity": "low",
                    "method": method,
                    "message": f"Authorized method '{method}' has no recorded coverage.",
                }
            )
    return gaps


def correlate_recon(session: Session, project: AssessmentProject) -> dict[str, Any]:
    project = effective_project(project)  # type: ignore[assignment]
    snapshot = recon_snapshot(session, project)
    endpoints = list_endpoints(session, project_id=project.id)
    coverage = list_coverage(session, project_id=project.id)
    endpoints_by_asset: dict[str, int] = Counter(
        endpoint.asset_id for endpoint in endpoints if endpoint.asset_id
    )
    technologies = sorted(
        {tech for endpoint in endpoints for tech in (endpoint.technology or []) if tech}
    )
    relationships: list[dict[str, Any]] = []
    for asset in snapshot["assets"]:
        resolved_ips = (asset.get("details") or {}).get("resolved_ips")
        relationships.append(
            {
                "type": "asset",
                "identifier": asset["identifier"],
                "kind": asset["kind"],
                "resolved_ips": resolved_ips if isinstance(resolved_ips, list) else [],
                "service_count": sum(
                    1 for service in snapshot["services"] if service["asset_id"] == asset["id"]
                ),
                "endpoint_count": endpoints_by_asset.get(asset["id"], 0),
            }
        )
    return {
        "project_id": project.id,
        "relationships": relationships,
        "endpoint_count": len(endpoints),
        "endpoints_by_asset": dict(endpoints_by_asset),
        "technologies": technologies,
        "coverage": [
            {
                "method": item.method,
                "target": item.target,
                "port": item.port,
                "protocol": item.protocol,
                "status": item.status,
                "result_count": item.result_count,
            }
            for item in coverage
        ],
        "gaps": derive_recon_gaps(session, project),
    }
