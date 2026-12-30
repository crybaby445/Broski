"""Test doubles for research LLM providers."""

from __future__ import annotations

import json
from typing import Any

from broski.agents.providers.base import LLMMessage, LLMProvider, LLMResponse


class FakeResearchProvider(LLMProvider):
    name = "fake-research"
    model = "fake-research-model"

    def __init__(self, items_override: list[dict[str, Any]] | None = None) -> None:
        self.items_override = items_override
        self.calls: list[dict[str, Any]] = []

    def _first_evidence_id(self, payload: dict[str, Any]) -> str | None:
        ids = payload["research_context"]["allowed_evidence_ids"]
        return ids[0] if ids else None

    def _finding_id(self, payload: dict[str, Any], token: str) -> str | None:
        for finding in payload["research_context"]["dossier"].get("findings", []):
            if token.lower() in str(finding.get("title") or "").lower():
                return str(finding["id"])
        return None

    def _intel_refs(self, record: dict[str, Any]) -> list[dict[str, str]]:
        return [
            {
                "title": str(ref.get("title") or ref.get("url") or ""),
                "url": str(ref.get("url") or ""),
            }
            for ref in record.get("references", [])
            if isinstance(ref, dict) and ref.get("url")
        ]

    def _vulnerability_items(self, payload: dict[str, Any]) -> list[dict[str, Any]]:
        evidence_id = self._first_evidence_id(payload)
        items: list[dict[str, Any]] = []
        for record in payload["research_context"]["intel"].get("records", []):
            if record.get("kind") != "cve" or not record.get("cve_id"):
                continue
            if not evidence_id:
                continue
            refs = self._intel_refs(record)
            if not refs:
                continue
            items.append(
                {
                    "research_type": "vulnerability",
                    "title": f"{record['title']} ({record['cve_id']})",
                    "summary": record.get("description") or record["title"],
                    "intel_id": record.get("intel_id"),
                    "cve_refs": [record["cve_id"]],
                    "cwe_refs": list(record.get("cwe_refs", [])),
                    "severity": record.get("severity"),
                    "cvss_score": record.get("cvss_score"),
                    "confidence": "medium",
                    "known_exploitation": record.get("known_exploitation", "unknown"),
                    "rationale": (
                        "Candidate matched the observed service fingerprint "
                        "to the supplied intel record."
                    ),
                    "validation_steps": list(record.get("validation_steps", [])),
                    "evidence_ids": [evidence_id],
                    "finding_ids": [],
                    "references": refs,
                }
            )
        return items

    def _exposure_items(self, payload: dict[str, Any]) -> list[dict[str, Any]]:
        evidence_id = self._first_evidence_id(payload)
        items: list[dict[str, Any]] = []
        for record in payload["research_context"]["intel"].get("records", []):
            if record.get("kind") != "behavior" or not evidence_id:
                continue
            put_finding = self._finding_id(payload, "PUT")
            items.append(
                {
                    "research_type": "exposure",
                    "title": record.get("title") or "HTTP PUT file-write exposure",
                    "summary": record.get("description") or "Observed PUT exposure.",
                    "intel_id": record.get("intel_id"),
                    "cwe_refs": list(record.get("cwe_refs", [])),
                    "severity": record.get("severity"),
                    "confidence": "medium",
                    "known_exploitation": record.get("known_exploitation", "unknown"),
                    "rationale": "Finding and evidence indicate HTTP PUT is enabled.",
                    "validation_steps": list(record.get("validation_steps", [])),
                    "evidence_ids": [evidence_id],
                    "finding_ids": [put_finding] if put_finding else [],
                    "references": self._intel_refs(record),
                }
            )
        manager_id = self._finding_id(payload, "Manager")
        if manager_id and evidence_id:
            items.append(
                {
                    "research_type": "exposure",
                    "title": "Tomcat Manager interface exposed",
                    "summary": "Scanner finding reports the Tomcat Manager interface is reachable.",
                    "confidence": "medium",
                    "known_exploitation": "unknown",
                    "rationale": "Grounding comes from the scanner finding and captured evidence.",
                    "evidence_ids": [evidence_id],
                    "finding_ids": [manager_id],
                    "references": [
                        {
                            "title": "Apache Tomcat Manager App documentation",
                            "url": "https://tomcat.apache.org/tomcat-9.0-doc/manager-howto.html",
                        }
                    ],
                }
            )
        examples_id = self._finding_id(payload, "examples")
        if examples_id and evidence_id:
            items.append(
                {
                    "research_type": "exposure",
                    "title": "Tomcat examples exposed",
                    "summary": (
                        "Scanner finding reports bundled example applications are reachable."
                    ),
                    "confidence": "medium",
                    "known_exploitation": "unknown",
                    "rationale": "Grounding comes from the scanner finding and captured evidence.",
                    "evidence_ids": [evidence_id],
                    "finding_ids": [examples_id],
                    "references": [
                        {
                            "title": "Apache Tomcat Examples documentation",
                            "url": "https://tomcat.apache.org/tomcat-9.0-doc/examples.html",
                        }
                    ],
                }
            )
        headers_id = self._finding_id(payload, "security headers")
        if headers_id and evidence_id:
            for header, url in (
                (
                    "Content-Security-Policy",
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy",
                ),
                (
                    "X-Content-Type-Options",
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
                ),
                (
                    "Permissions-Policy",
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
                ),
            ):
                items.append(
                    {
                        "research_type": "exposure",
                        "title": f"Missing {header} header",
                        "summary": (
                            f"Scanner finding reports the {header} response header is missing."
                        ),
                        "confidence": "medium",
                        "known_exploitation": "unknown",
                        "rationale": (
                            "Grounding comes from the scanner finding and response evidence."
                        ),
                        "evidence_ids": [evidence_id],
                        "finding_ids": [headers_id],
                        "references": [{"title": f"{header} reference", "url": url}],
                    }
                )
        return items

    def _exploitation_items(self, payload: dict[str, Any]) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        seen: set[tuple[str, ...]] = set()
        for existing in payload["research_context"].get("existing_research_items", []):
            cves = tuple(str(cve) for cve in existing.get("cve_refs", []))
            if not cves or cves in seen:
                continue
            details = existing.get("details") or {}
            intel_id = details.get("intel_id")
            record = next(
                (
                    record
                    for record in payload["research_context"]["intel"].get(
                        "records", []
                    )
                    if record.get("intel_id") == intel_id
                ),
                None,
            )
            if record is None:
                continue
            refs = self._intel_refs(record)
            if not refs:
                continue
            seen.add(cves)
            items.append(
                {
                    "research_type": "exploitation",
                    "title": f"Exploitation context: {existing.get('title')}",
                    "summary": record.get("exploitation_context")
                    or "Review public exploitation context and preconditions.",
                    "intel_id": intel_id,
                    "cve_refs": list(cves),
                    "cwe_refs": list(existing.get("cwe_refs", [])),
                    "severity": existing.get("severity"),
                    "confidence": "medium",
                    "known_exploitation": existing.get(
                        "known_exploitation", "unknown"
                    ),
                    "rationale": "Derived from the grounded vulnerability research item.",
                    "exploitation_context": record.get("exploitation_context") or "",
                    "evidence_ids": list(existing.get("evidence_ids", [])),
                    "finding_ids": list(existing.get("finding_ids", [])),
                    "related_research_item_id": existing.get("id"),
                    "references": refs,
                }
            )
        return items

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        payload = json.loads(messages[0].content)
        self.calls.append(payload)
        agent = payload.get("agent")
        if self.items_override is not None:
            items = self.items_override
            narrative = "Structured research narrative"
        elif agent == "research_vuln":
            items = self._vulnerability_items(payload)
            narrative = "Structured vulnerability research"
        elif agent == "research_exposure":
            items = self._exposure_items(payload)
            narrative = "Structured exposure research"
        elif agent == "research_exploit":
            items = self._exploitation_items(payload)
            narrative = "Structured exploitation context"
        else:
            items = []
            narrative = "Structured research narrative"
        return LLMResponse(
            text=json.dumps({"narrative": narrative, "items": items}),
            provider=self.name,
            model=self.model,
            usage={"total_tokens": 20},
        )
