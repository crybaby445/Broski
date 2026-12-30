"""Dedicated vulnerability intelligence enumeration agent."""

from __future__ import annotations

from typing import Any

from broski.agents.base import AgentContext, AgentExecution, BaseAgent
from broski.domain import recon as recon_service
from broski.domain import research as research_service
from broski.domain.intel import (
    IntelProvider,
    IntelQueryResult,
    build_intel_provider,
)


class VulnerabilityIntelAgent(BaseAgent):
    agent_name = "vuln_intel"
    default_skill_id = None

    def input_summary(self, context: AgentContext) -> dict[str, Any]:
        snapshot = recon_service.recon_snapshot(context.session, context.project)
        return {
            "project_id": context.project.id,
            "service_count": snapshot["service_count"],
            "online_enabled": context.settings.intel.online_enabled,
        }

    def execute(self, context: AgentContext) -> AgentExecution:
        dossier = research_service.research_dossier(context.session, context.project)
        provider = context.intel_provider
        if not isinstance(provider, IntelProvider):
            provider = build_intel_provider(context.settings.intel)
            context.intel_provider = provider
        result = provider.query(dossier)
        if not isinstance(result, IntelQueryResult):
            result = IntelQueryResult(
                status="unavailable",
                provider=getattr(provider, "name", "intel"),
                errors=["Intel provider returned no result"],
            )
        context.intel_result = result
        failure_code: str | None = None
        if not result.available:
            failure_code = "intel_unavailable"
        elif result.errors:
            failure_code = "intel_provider_degraded"
        cves = sorted(
            {
                record.cve_id
                for record in result.records
                if record.cve_id
            }
        )
        output = {
            "agent": self.agent_name,
            "intel_status": result.status,
            "intel_provider": result.provider,
            "record_count": len(result.records),
            "cves": cves,
            "cve_count": len(cves),
            "intel_errors": list(result.errors),
            "failure_code": failure_code,
        }
        if not result.available:
            return AgentExecution(
                output_summary=output,
                status="failed",
                error="; ".join(result.errors) or "Intel provider unavailable",
            )
        return AgentExecution(
            output_summary=output,
            status="partial" if result.errors else "succeeded",
        )
