"""Safe HTTP OPTIONS/Allow method discovery adapter."""

from __future__ import annotations

import json
from typing import Any

from broski.tools.adapters.common import detect_https_target, fetch_with_redirects
from broski.tools.base import (
    ServiceObservation,
    ToolAdapter,
    ToolContext,
    ToolExecutionError,
    ToolResult,
    target_asset_observation,
)
from broski.tools.http_client import HttpTarget, parse_http_target

_PROBE_PATHS = ("/broski-options-probe.txt",)


def _parse_allow(headers: dict[str, str]) -> list[str]:
    raw = headers.get("allow", "")
    return sorted({item.strip().upper() for item in raw.split(",") if item.strip()})


class HttpMethodsAdapter(ToolAdapter):
    method = "http_methods"

    def execute(self, context: ToolContext) -> ToolResult:
        target = detect_https_target(
            context, parse_http_target(context.target, context.port)
        )
        paths: list[str] = []
        for path in (target.path, *_PROBE_PATHS):
            if path not in paths:
                paths.append(path)
        probes: list[dict[str, Any]] = []
        chosen: dict[str, Any] | None = None
        for path in paths:
            probe_target = HttpTarget(
                scheme=target.scheme,
                host=target.host,
                port=target.port,
                path=path,
            )
            outcome = fetch_with_redirects(
                context, probe_target, follow_redirects=False, method="OPTIONS"
            )
            response = outcome.response
            if response is None:
                continue
            allowed_methods = _parse_allow(response.headers)
            probe = {
                "url": probe_target.display_url,
                "status_code": response.status_code,
                "headers": response.headers,
                "allow_header": response.headers.get("allow"),
                "allowed_methods": allowed_methods,
            }
            probes.append(probe)
            if chosen is None:
                chosen = probe
            if "PUT" in allowed_methods:
                chosen = probe
                break
        if chosen is None:
            raise ToolExecutionError(
                f"No HTTP OPTIONS response received from {target.display_url}"
            )
        summary = {
            "requested_url": target.display_url,
            "final_url": chosen["url"],
            "url": chosen["url"],
            "status_code": chosen["status_code"],
            "headers": chosen["headers"],
            "allow_header": chosen["allow_header"],
            "allowed_methods": chosen["allowed_methods"],
            "put_allowed": "PUT" in chosen["allowed_methods"],
            "probes": probes,
        }
        raw = json.dumps(summary, indent=2, sort_keys=True).encode("utf-8")
        scheme_name = "https" if target.scheme == "https" else "http"
        return ToolResult(
            summary=summary,
            raw_output=raw,
            raw_filename="http_methods.json",
            evidence_kind="http_methods",
            assets=[target_asset_observation(context)],
            services=[
                ServiceObservation(
                    port=target.port,
                    protocol="tcp",
                    name=scheme_name,
                    product=chosen["headers"].get("server"),
                    details={
                        "status_code": chosen["status_code"],
                        "allowed_methods": chosen["allowed_methods"],
                    },
                )
            ],
        )
