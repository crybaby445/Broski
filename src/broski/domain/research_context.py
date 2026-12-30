"""Normalized context shared by research prompts and verifiers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from broski.domain.intel import IntelQueryResult


@dataclass(frozen=True)
class ResearchContext:
    dossier: dict[str, Any]
    intel: IntelQueryResult
    asset_ids: frozenset[str]
    asset_identifiers: dict[str, str]
    service_ids: frozenset[str]
    service_by_id: dict[str, dict[str, Any]]
    endpoint_ids: frozenset[str]
    finding_ids: frozenset[str]
    evidence_ids: frozenset[str]
    research_item_ids: frozenset[str]

    def service_context(self, service: dict[str, Any] | None) -> dict[str, Any]:
        if not service:
            return {}
        asset_id = service.get("asset_id")
        return {
            "asset_id": asset_id,
            "asset_identifier": self.asset_identifiers.get(str(asset_id))
            if asset_id
            else None,
            "service_id": service.get("id"),
            "port": service.get("port"),
            "protocol": service.get("protocol"),
            "service": service.get("name"),
            "product": service.get("product"),
            "version": service.get("version"),
        }


def build_research_context(
    dossier: dict[str, Any], intel: IntelQueryResult
) -> ResearchContext:
    assets = [item for item in dossier.get("assets", []) if isinstance(item, dict)]
    services = [item for item in dossier.get("services", []) if isinstance(item, dict)]
    endpoints = [
        item for item in dossier.get("endpoints", []) if isinstance(item, dict)
    ]
    findings = [item for item in dossier.get("findings", []) if isinstance(item, dict)]
    evidence = [item for item in dossier.get("evidence", []) if isinstance(item, dict)]
    research_items = [
        item for item in dossier.get("research_items", []) if isinstance(item, dict)
    ]
    asset_identifiers = {
        str(item["id"]): str(item.get("identifier") or "")
        for item in assets
        if isinstance(item.get("id"), str)
    }
    return ResearchContext(
        dossier=dossier,
        intel=intel,
        asset_ids=frozenset(asset_identifiers),
        asset_identifiers=asset_identifiers,
        service_ids=frozenset(
            str(item["id"]) for item in services if isinstance(item.get("id"), str)
        ),
        service_by_id={
            str(item["id"]): item
            for item in services
            if isinstance(item.get("id"), str)
        },
        endpoint_ids=frozenset(
            str(item["id"]) for item in endpoints if isinstance(item.get("id"), str)
        ),
        finding_ids=frozenset(
            str(item["id"]) for item in findings if isinstance(item.get("id"), str)
        ),
        evidence_ids=frozenset(
            str(item["id"]) for item in evidence if isinstance(item.get("id"), str)
        ),
        research_item_ids=frozenset(
            str(item["id"])
            for item in research_items
            if isinstance(item.get("id"), str)
        ),
    )
