"""Specialized passive reconnaissance analysis agents and suite runner."""

from __future__ import annotations

import json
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
from broski.agents.prompts import RECON_SPECIALIST_SYSTEM_PROMPT
from broski.agents.providers.base import LLMProvider
from broski.agents.providers.budget import BudgetedProvider
from broski.agents.skills import build_system_prompt
from broski.core.config import Settings
from broski.domain import projects as project_service
from broski.domain import recon as recon_service


class _ReconAnalysisAgent(BaseAgent):
    default_skill_id: str | None = None

    def _payload(self, context: AgentContext) -> dict[str, Any]:
        raise NotImplementedError

    def _deterministic(self, context: AgentContext, payload: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def input_summary(self, context: AgentContext) -> dict[str, Any]:
        snapshot = recon_service.recon_snapshot(context.session, context.project)
        return {
            "project_id": context.project.id,
            "asset_count": snapshot["asset_count"],
            "service_count": snapshot["service_count"],
            "endpoint_count": snapshot["endpoint_count"],
            "coverage_count": snapshot["coverage_count"],
        }

    def execute(self, context: AgentContext) -> AgentExecution:
        payload = self._payload(context)
        deterministic = self._deterministic(context, payload)
        response, llm_error = call_llm(
            context,
            system=build_system_prompt(RECON_SPECIALIST_SYSTEM_PROMPT, context.skill),
            user=json.dumps(payload, sort_keys=True, default=str),
        )
        output = {
            **deterministic,
            "llm_narrative": response.text if response is not None else None,
            "llm_error": llm_error,
            "failure_code": (
                llm_failure_code(llm_error) if response is None else None
            ),
        }
        if response is not None:
            return AgentExecution(
                output_summary=output,
                status="succeeded",
                provider=response.provider,
                model=response.model,
                usage=response.usage,
            )
        return AgentExecution(
            output_summary=output, status="partial", error=llm_error
        )


class ReconIntakeAgent(_ReconAnalysisAgent):
    agent_name = "recon_intake"
    default_skill_id = "recon-intake"

    def _payload(self, context: AgentContext) -> dict[str, Any]:
        return recon_service.recon_snapshot(context.session, context.project)

    def _deterministic(
        self, context: AgentContext, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return {
            "agent": self.agent_name,
            "authorization_present": payload["authorization_present"],
            "scan_roots": payload["scan_roots"],
            "allowed_methods": payload["allowed_methods"],
            "asset_count": payload["asset_count"],
            "service_count": payload["service_count"],
            "endpoint_count": payload["endpoint_count"],
            "gaps": recon_service.derive_recon_gaps(
                context.session, context.project
            ),
        }


class DnsSubdomainAgent(_ReconAnalysisAgent):
    agent_name = "recon_dns"
    default_skill_id = "recon-dns-subdomain"

    def _payload(self, context: AgentContext) -> dict[str, Any]:
        snapshot = recon_service.recon_snapshot(context.session, context.project)
        domains = [
            asset for asset in snapshot["assets"] if asset["kind"] == "domain"
        ]
        coverage = [
            item
            for item in recon_service.list_coverage(
                context.session, project_id=context.project.id
            )
            if item.method in ("dns_lookup", "subfinder", "amass")
        ]
        leads = [
            {
                "kind": lead.kind,
                "value": lead.value,
                "source": lead.source,
                "status": lead.status,
            }
            for lead in recon_service.list_leads(
                context.session, project_id=context.project.id
            )
        ]
        return {
            "domains": domains,
            "leads": leads,
            "dns_coverage": [
                {
                    "method": item.method,
                    "target": item.target,
                    "status": item.status,
                    "result_count": item.result_count,
                }
                for item in coverage
            ],
        }

    def _deterministic(
        self, context: AgentContext, payload: dict[str, Any]
    ) -> dict[str, Any]:
        domains = payload["domains"]
        resolved = {
            asset["identifier"]: (asset.get("details") or {}).get("resolved_ips", [])
            for asset in domains
        }
        covered = {
            item["target"] for item in payload["dns_coverage"] if item["status"] == "succeeded"
        }
        return {
            "agent": self.agent_name,
            "domain_count": len(domains),
            "domains": [asset["identifier"] for asset in domains],
            "resolved_ips": resolved,
            "leads": payload["leads"],
            "lead_count": len(payload["leads"]),
            "uncovered_domains": [
                asset["identifier"]
                for asset in domains
                if asset["identifier"] not in covered
            ],
        }


class WebSurfaceAgent(_ReconAnalysisAgent):
    agent_name = "recon_web"
    default_skill_id = "recon-web-fingerprint"

    def _payload(self, context: AgentContext) -> dict[str, Any]:
        snapshot = recon_service.recon_snapshot(context.session, context.project)
        endpoints = recon_service.list_endpoints(
            context.session, project_id=context.project.id
        )
        web_services = [
            service
            for service in snapshot["services"]
            if (service.get("name") or "").lower() in ("http", "https")
            or service["port"] in (80, 443, 8080, 8443)
        ]
        return {
            "web_services": web_services,
            "endpoints": [
                {
                    "url": endpoint.url,
                    "status_code": endpoint.status_code,
                    "title": endpoint.title,
                    "content_type": endpoint.content_type,
                    "technology": endpoint.technology,
                    "source": endpoint.source,
                }
                for endpoint in endpoints
            ],
        }

    def _deterministic(
        self, context: AgentContext, payload: dict[str, Any]
    ) -> dict[str, Any]:
        techniques = sorted(
            {
                tech
                for endpoint in payload["endpoints"]
                for tech in (endpoint.get("technology") or [])
                if tech
            }
        )
        tls_services = [
            service
            for service in payload["web_services"]
            if (service.get("name") or "").lower() == "https"
            or service["port"] in (443, 8443)
        ]
        return {
            "agent": self.agent_name,
            "web_service_count": len(payload["web_services"]),
            "tls_service_count": len(tls_services),
            "endpoint_count": len(payload["endpoints"]),
            "technologies": techniques,
            "endpoints": payload["endpoints"],
        }


class PortServiceAgent(_ReconAnalysisAgent):
    agent_name = "recon_ports"
    default_skill_id = "recon-port-service"

    def _payload(self, context: AgentContext) -> dict[str, Any]:
        snapshot = recon_service.recon_snapshot(context.session, context.project)
        services_by_asset: dict[str, list[dict[str, Any]]] = {}
        for service in snapshot["services"]:
            services_by_asset.setdefault(service["asset_id"], []).append(service)
        uncovered = [
            asset["identifier"]
            for asset in snapshot["assets"]
            if asset["id"] not in services_by_asset
        ]
        return {
            "services": snapshot["services"],
            "assets_without_services": uncovered,
        }

    def _deterministic(
        self, context: AgentContext, payload: dict[str, Any]
    ) -> dict[str, Any]:
        ports = sorted({service["port"] for service in payload["services"]})
        products = sorted(
            {
                service["product"]
                for service in payload["services"]
                if service.get("product")
            }
        )
        return {
            "agent": self.agent_name,
            "service_count": len(payload["services"]),
            "open_ports": ports,
            "products": products,
            "assets_without_services": payload["assets_without_services"],
        }


class ContentDiscoveryAgent(_ReconAnalysisAgent):
    agent_name = "recon_content"
    default_skill_id = "recon-content-discovery"

    def _payload(self, context: AgentContext) -> dict[str, Any]:
        endpoints = recon_service.list_endpoints(
            context.session, project_id=context.project.id
        )
        return {
            "endpoints": [
                {
                    "url": endpoint.url,
                    "path": endpoint.path,
                    "status_code": endpoint.status_code,
                    "content_type": endpoint.content_type,
                    "source": endpoint.source,
                }
                for endpoint in endpoints
            ]
        }

    def _deterministic(
        self, context: AgentContext, payload: dict[str, Any]
    ) -> dict[str, Any]:
        endpoints = payload["endpoints"]
        paths = sorted({endpoint.get("path") or "/" for endpoint in endpoints})
        sources = sorted(
            {endpoint.get("source") or "unknown" for endpoint in endpoints}
        )
        return {
            "agent": self.agent_name,
            "endpoint_count": len(endpoints),
            "unique_paths": paths,
            "sources": sources,
            "endpoints": endpoints,
        }


class ReconCorrelationAgent(_ReconAnalysisAgent):
    agent_name = "recon_correlate"
    default_skill_id = "recon-correlation"

    def _payload(self, context: AgentContext) -> dict[str, Any]:
        return recon_service.correlate_recon(context.session, context.project)

    def _deterministic(
        self, context: AgentContext, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return {
            "agent": self.agent_name,
            "relationships": payload["relationships"],
            "endpoint_count": payload["endpoint_count"],
            "technologies": payload["technologies"],
            "coverage": payload["coverage"],
            "gaps": payload["gaps"],
        }


class ReconStrategyAgent(_ReconAnalysisAgent):
    agent_name = "recon_plan"
    default_skill_id = "recon-strategy"

    def _payload(self, context: AgentContext) -> dict[str, Any]:
        snapshot = recon_service.recon_snapshot(context.session, context.project)
        return {
            "snapshot": snapshot,
            "gaps": recon_service.derive_recon_gaps(
                context.session, context.project
            ),
        }

    def _deterministic(
        self, context: AgentContext, payload: dict[str, Any]
    ) -> dict[str, Any]:
        suggestions: list[dict[str, Any]] = []
        seen: set[str] = set()
        for gap in payload["gaps"]:
            code = gap.get("code")
            method: str | None = None
            if code == "dns_coverage_missing":
                method = "dns_lookup"
            elif code == "service_coverage_missing":
                method = "nmap"
            elif code == "endpoint_coverage_missing":
                method = "httpx"
            elif code == "method_not_attempted":
                method = gap.get("method")
            if not method or method in seen:
                continue
            seen.add(method)
            suggestions.append(
                {
                    "method": method,
                    "reason": gap.get("message", code),
                    "gap": code,
                }
            )
        return {
            "agent": self.agent_name,
            "gaps": payload["gaps"],
            "suggestions": suggestions,
            "note": "Suggestions only; actions execute via policy-gated recon loop/plans.",
        }


class ReconQAAgent(_ReconAnalysisAgent):
    agent_name = "recon_validate"
    default_skill_id = "recon-evidence-qa"

    def _payload(self, context: AgentContext) -> dict[str, Any]:
        endpoints = recon_service.list_endpoints(
            context.session, project_id=context.project.id
        )
        coverage = recon_service.list_coverage(
            context.session, project_id=context.project.id
        )
        snapshot = recon_service.recon_snapshot(context.session, context.project)
        return {
            "endpoints_without_evidence": [
                endpoint.url for endpoint in endpoints if not endpoint.evidence_ids
            ],
            "coverage_without_job": [
                {
                    "method": item.method,
                    "target": item.target,
                }
                for item in coverage
                if item.status == "succeeded" and not item.job_id
            ],
            "assets_missing_metadata": [
                asset["identifier"]
                for asset in snapshot["assets"]
                if not (asset.get("details") or {}).get("exposure")
                or not (asset.get("details") or {}).get("criticality")
            ],
        }

    def _deterministic(
        self, context: AgentContext, payload: dict[str, Any]
    ) -> dict[str, Any]:
        issues: list[str] = []
        if payload["endpoints_without_evidence"]:
            issues.append("endpoint_evidence_missing")
        if payload["coverage_without_job"]:
            issues.append("coverage_job_reference_missing")
        if payload["assets_missing_metadata"]:
            issues.append("asset_metadata_missing")
        return {
            "agent": self.agent_name,
            "issues": issues,
            "issue_count": len(issues),
            **payload,
        }


RECON_SUITE_AGENTS: tuple[type[_ReconAnalysisAgent], ...] = (
    ReconIntakeAgent,
    DnsSubdomainAgent,
    WebSurfaceAgent,
    PortServiceAgent,
    ContentDiscoveryAgent,
    ReconCorrelationAgent,
    ReconStrategyAgent,
    ReconQAAgent,
)


class ReconSuiteSummary(BaseModel):
    project_id: str
    status: str
    agents: list[str] = Field(default_factory=list)
    agent_run_ids: list[str] = Field(default_factory=list)
    llm_used: bool = False
    llm_calls: int = 0
    llm_total_tokens: int = 0
    llm_errors: list[str] = Field(default_factory=list)
    outputs: list[dict[str, Any]] = Field(default_factory=list)


def run_recon_analysis_suite(
    session: Any,
    *,
    settings: Settings,
    project_id: str,
    actor_id: str,
    provider: LLMProvider | None = None,
) -> ReconSuiteSummary:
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
    context = AgentContext(
        session=session,
        settings=settings,
        project=project,
        actor_id=actor_id,
        provider=budgeted,
    )
    outcomes: list[AgentOutcome] = []
    for agent_cls in RECON_SUITE_AGENTS:
        outcomes.append(agent_cls().run(context))
    statuses = [outcome.status for outcome in outcomes]
    if all(status == "succeeded" for status in statuses):
        status = "succeeded"
    elif any(status in ("succeeded", "partial") for status in statuses):
        status = "partial"
    else:
        status = "failed"
    llm_errors = [
        f"{outcome.agent_name}: {outcome.output_summary.get('llm_error')}"
        for outcome in outcomes
        if outcome.output_summary.get("llm_error")
    ]
    return ReconSuiteSummary(
        project_id=project_id,
        status=status,
        agents=[outcome.agent_name for outcome in outcomes],
        agent_run_ids=[outcome.run_id for outcome in outcomes],
        llm_used=any(outcome.provider is not None for outcome in outcomes),
        llm_calls=budgeted.calls if budgeted is not None else 0,
        llm_total_tokens=budgeted.total_tokens if budgeted is not None else 0,
        llm_errors=llm_errors,
        outputs=[outcome.output_summary for outcome in outcomes],
    )
