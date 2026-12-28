"""Reconnaissance Intelligence agent: inventory summary and information gaps."""

from __future__ import annotations

import json
from typing import Any

from broski.agents.base import AgentContext, AgentExecution, BaseAgent, call_llm
from broski.agents.prompts import RECON_SYSTEM_PROMPT
from broski.agents.skills import build_system_prompt
from broski.domain.inventory import list_assets, list_services


class ReconAgent(BaseAgent):
    agent_name = "recon"
    default_skill_id = "recon-inventory"

    def input_summary(self, context: AgentContext) -> dict[str, Any]:
        assets = list_assets(context.session, project_id=context.project.id)
        services = list_services(context.session, project_id=context.project.id)
        return {
            "project_id": context.project.id,
            "asset_count": len(assets),
            "service_count": len(services),
        }

    def execute(self, context: AgentContext) -> AgentExecution:
        assets = list_assets(context.session, project_id=context.project.id)
        services = list_services(context.session, project_id=context.project.id)

        services_by_asset: dict[str, list[dict[str, Any]]] = {}
        for service in services:
            services_by_asset.setdefault(service.asset_id, []).append(
                {
                    "port": service.port,
                    "protocol": service.protocol,
                    "name": service.name,
                    "product": service.product,
                    "version": service.version,
                }
            )

        asset_payload: list[dict[str, Any]] = []
        missing_information: list[dict[str, Any]] = []
        relationships: list[dict[str, Any]] = []
        for asset in assets:
            details = asset.details or {}
            asset_services = services_by_asset.get(asset.id, [])
            asset_payload.append(
                {
                    "id": asset.id,
                    "identifier": asset.identifier,
                    "kind": asset.kind,
                    "details": details,
                    "services": asset_services,
                }
            )
            missing: list[str] = []
            if not details.get("exposure"):
                missing.append("exposure")
            if not details.get("criticality"):
                missing.append("criticality")
            if not asset_services:
                missing.append("services")
            if missing:
                missing_information.append(
                    {
                        "asset_id": asset.id,
                        "identifier": asset.identifier,
                        "missing": missing,
                    }
                )
            relationships.append(
                {
                    "asset_id": asset.id,
                    "identifier": asset.identifier,
                    "service_count": len(asset_services),
                }
            )

        inventory = {
            "assets": asset_payload,
            "relationships": relationships,
            "missing_information": missing_information,
        }
        response, llm_error = call_llm(
            context,
            system=build_system_prompt(RECON_SYSTEM_PROMPT, context.skill),
            user=json.dumps(inventory, sort_keys=True, default=str),
        )
        output: dict[str, Any] = {
            "asset_count": len(assets),
            "service_count": len(services),
            "relationships": relationships,
            "missing_information": missing_information,
            "llm_narrative": response.text if response is not None else None,
            "llm_error": llm_error,
        }
        if response is not None:
            return AgentExecution(
                output_summary=output,
                status="succeeded",
                provider=response.provider,
                model=response.model,
                usage=response.usage,
            )
        return AgentExecution(output_summary=output, status="partial", error=llm_error)
