"""Safe metadata endpoint probe for authoritative product/version extraction."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from broski.tools.adapters.common import fetch_with_redirects
from broski.tools.base import (
    ServiceObservation,
    ToolAdapter,
    ToolContext,
    ToolExecutionError,
    ToolResult,
    target_asset_observation,
)
from broski.tools.http_client import parse_http_target


def _load_probes() -> list[dict[str, Any]]:
    path = Path(os.environ.get("BROSKI_METADATA_PROBES_FILE", "config/metadata_probes.json"))
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    probes = data.get("probes") if isinstance(data, dict) else None
    return [item for item in probes if isinstance(item, dict)] if isinstance(probes, list) else []


def _parse_probe(parser: str, payload: Any) -> tuple[str | None, str | None, dict[str, Any]]:
    if parser == "solr_system_info" and isinstance(payload, dict):
        raw_lucene = payload.get("lucene")
        lucene: dict[str, Any] = raw_lucene if isinstance(raw_lucene, dict) else {}
        version = lucene.get("solr-spec-version") or lucene.get("solr-impl-version")
        if isinstance(version, str) and version.strip():
            return "Apache Solr", version.strip(), {"solr_spec_version": version.strip()}
    return None, None, {}


class HttpMetadataProbeAdapter(ToolAdapter):
    method = "http_metadata_probe"

    def execute(self, context: ToolContext) -> ToolResult:
        base = parse_http_target(context.target, context.port)
        attempts: list[dict[str, Any]] = []
        product: str | None = None
        version: str | None = None
        matched: dict[str, Any] | None = None
        for probe in _load_probes():
            path = str(probe.get("path") or "")
            parser = str(probe.get("parser") or "")
            if not path.startswith("/") or not parser:
                continue
            url = f"{base.scheme}://{context.host}:{base.port}{path}"
            try:
                probe_target = parse_http_target(url)
                outcome = fetch_with_redirects(context, probe_target, follow_redirects=False)
            except ToolExecutionError as exc:
                attempts.append({"probe": probe.get("id"), "path": path, "error": str(exc)})
                continue
            response = outcome.response
            if response is None:
                attempts.append({"probe": probe.get("id"), "path": path, "error": outcome.error})
                continue
            body_text = response.body.decode("utf-8", errors="replace")
            parsed_payload: Any = None
            if response.status_code == 200:
                try:
                    parsed_payload = json.loads(body_text)
                except ValueError:
                    parsed_payload = None
            attempt: dict[str, Any] = {
                "probe": probe.get("id"),
                "path": path,
                "url": response.url,
                "status_code": response.status_code,
                "content_type": response.headers.get("content-type"),
            }
            if parsed_payload is not None:
                p, v, meta = _parse_probe(parser, parsed_payload)
                if p and v:
                    product, version = p, v
                    matched = {**attempt, **meta, "body_preview": body_text[:1000]}
                    attempt.update({"product": p, "version": v, **meta})
            attempts.append(attempt)
            if product and version:
                break
        summary = {
            "target": context.host,
            "port": base.port,
            "product": product,
            "version": version,
            "matched_probe": matched,
            "attempts": attempts,
        }
        raw = json.dumps(summary, indent=2, sort_keys=True).encode("utf-8")
        if not product or not version:
            raise ToolExecutionError(
                "No product/version metadata probe matched; " + json.dumps(attempts)[:500]
            )
        return ToolResult(
            summary=summary,
            raw_output=raw,
            raw_filename="http_metadata_probe.json",
            evidence_kind="http_metadata",
            assets=[target_asset_observation(context)],
            services=[
                ServiceObservation(
                    port=base.port,
                    protocol="tcp",
                    name=base.scheme,
                    product=product,
                    version=version,
                    details={
                        "metadata_probe": matched,
                        "fingerprint_source": "http_metadata_probe",
                    },
                )
            ],
        )
