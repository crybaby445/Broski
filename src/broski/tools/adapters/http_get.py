"""Single HTTP GET probe adapter with policy-checked redirects."""

from __future__ import annotations

import json

from broski.tools.adapters.common import fetch_with_redirects
from broski.tools.adapters.fingerprint import derive_product_version, extract_links, extract_title
from broski.tools.base import (
    ServiceObservation,
    ToolAdapter,
    ToolContext,
    ToolExecutionError,
    ToolResult,
    target_asset_observation,
)
from broski.tools.http_client import parse_http_target


class HttpGetAdapter(ToolAdapter):
    method = "http_get"

    def execute(self, context: ToolContext) -> ToolResult:
        target = parse_http_target(context.target, context.port)
        outcome = fetch_with_redirects(context, target, follow_redirects=True)
        response = outcome.response
        if response is None:
            raise ToolExecutionError(outcome.error or "No HTTP response received")
        effective_target = outcome.final_target or target

        body_text = response.body.decode("utf-8", errors="replace")
        title = extract_title(body_text)
        product, version = derive_product_version(
            response.headers.get("server"), title, body_text[:4000]
        )
        links = extract_links(response.url, body_text)
        summary = {
            "requested_url": target.display_url,
            "final_url": response.url,
            "scheme_switched": outcome.scheme_switched,
            "status_code": response.status_code,
            "headers": response.headers,
            "title": title,
            "product": product,
            "version": version,
            "body_preview": body_text[:2000],
            "body_bytes": len(response.body),
            "body_truncated": response.truncated,
            "links": links,
            "redirects": outcome.redirects,
            "blocked_redirect": outcome.blocked_redirect,
        }
        if outcome.error:
            summary["note"] = outcome.error
        raw = json.dumps(summary, indent=2, sort_keys=True).encode("utf-8")
        scheme_name = "https" if effective_target.scheme == "https" else "http"
        return ToolResult(
            summary=summary,
            raw_output=raw,
            raw_filename="http_get.json",
            evidence_kind="http_response",
            assets=[target_asset_observation(context)],
            services=[
                ServiceObservation(
                    port=target.port,
                    protocol="tcp",
                    name=scheme_name,
                    product=product or response.headers.get("server"),
                    version=version,
                    details={
                        "status_code": response.status_code,
                        "final_url": response.url,
                        "title": title,
                    },
                )
            ],
        )
