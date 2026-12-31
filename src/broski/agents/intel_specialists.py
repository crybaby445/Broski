"""Dedicated vulnerability intelligence enumeration agent."""

from __future__ import annotations

import json
from typing import Any

from broski.agents.base import AgentContext, AgentExecution, BaseAgent, call_llm
from broski.agents.json_utils import extract_json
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
        llm_aliases: list[dict[str, str]] = []
        if (
            not result.records
            and dossier.get("services")
            and context.provider is not None
        ):
            response, _error = call_llm(
                context,
                system=(
                    "Resolve ambiguous service banners to vendor product/version terms "
                    "for authoritative CVE lookup. Do not invent CVE IDs. Return strict "
                    'JSON: {"products":[{"product":"Webmin","version":"1.910"}]}'
                ),
                user=json.dumps(
                    {
                        "services": [
                            {
                                "name": service.get("name"),
                                "product": service.get("product"),
                                "version": service.get("version"),
                            }
                            for service in dossier.get("services", [])[:10]
                            if isinstance(service, dict)
                        ]
                    },
                    sort_keys=True,
                ),
            )
            parsed = extract_json(response.text) if response is not None else None
            raw_products = parsed.get("products") if isinstance(parsed, dict) else None
            if isinstance(raw_products, list):
                synthetic_services = []
                for index, item in enumerate(raw_products[:10]):
                    if not isinstance(item, dict):
                        continue
                    product = str(item.get("product") or "").strip()
                    version = str(item.get("version") or "").strip()
                    if not product:
                        continue
                    llm_aliases.append({"product": product, "version": version})
                    synthetic_services.append(
                        {
                            "id": f"llm-product-{index}",
                            "name": "http",
                            "product": product,
                            "version": version or None,
                            "port": None,
                            "protocol": "tcp",
                        }
                    )
                if synthetic_services:
                    result = provider.query(
                        {**dossier, "services": synthetic_services}
                    )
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
            "llm_product_resolution": llm_aliases,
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
