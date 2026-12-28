"""Single HTTP GET probe adapter with policy-checked redirects."""

from __future__ import annotations

import json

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


class HttpGetAdapter(ToolAdapter):
    method = "http_get"

    def execute(self, context: ToolContext) -> ToolResult:
        target = parse_http_target(context.target, context.port)
        outcome = fetch_with_redirects(context, target, follow_redirects=True)
        response = outcome.response
        if response is None:
            raise ToolExecutionError(outcome.error or "No HTTP response received")

        summary = {
            "requested_url": target.display_url,
            "final_url": response.url,
            "status_code": response.status_code,
            "headers": response.headers,
            "body_preview": response.body.decode("utf-8", errors="replace")[:2000],
            "body_bytes": len(response.body),
            "body_truncated": response.truncated,
            "redirects": outcome.redirects,
            "blocked_redirect": outcome.blocked_redirect,
        }
        if outcome.error:
            summary["note"] = outcome.error
        raw = json.dumps(summary, indent=2, sort_keys=True).encode("utf-8")
        scheme_name = "https" if target.scheme == "https" else "http"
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
                    product=response.headers.get("server"),
                    details={"status_code": response.status_code, "final_url": response.url},
                )
            ],
        )
