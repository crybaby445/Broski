"""Approval-gated safe-template vulnerability detection adapter.

Only allowlisted, read-only HTTP checks are implemented; no exploit payloads.
"""

from __future__ import annotations

import json
from typing import Any

from broski.core.errors import ValidationError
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

SAFE_TEMPLATES: dict[str, str] = {
    "security_headers": "Checks for missing common security response headers",
    "server_disclosure": "Checks for Server/X-Powered-By disclosure headers",
    "cookie_flags": "Checks Set-Cookie attributes for Secure/HttpOnly/SameSite",
}


class VulnScanAdapter(ToolAdapter):
    method = "vuln_scan"

    def validate_parameters(self, parameters: dict[str, Any]) -> dict[str, Any]:
        unknown = set(parameters) - {"templates"}
        if unknown:
            raise ValidationError(
                f"Unknown vuln_scan parameters: {sorted(unknown)}", code="invalid_parameters"
            )
        if "templates" not in parameters or parameters["templates"] is None:
            return {"templates": sorted(SAFE_TEMPLATES)}
        raw_templates = parameters["templates"]
        if (
            not isinstance(raw_templates, list)
            or not raw_templates
            or not all(isinstance(item, str) for item in raw_templates)
        ):
            raise ValidationError(
                "templates must be a non-empty list of template ids",
                code="invalid_parameters",
            )
        selected: list[str] = []
        for raw in raw_templates:
            template_id = raw.strip().lower()
            if template_id not in SAFE_TEMPLATES:
                raise ValidationError(
                    f"Template '{raw}' is not in the safe template allowlist",
                    code="invalid_parameters",
                )
            if template_id not in selected:
                selected.append(template_id)
        return {"templates": selected}

    def execute(self, context: ToolContext) -> ToolResult:
        target = parse_http_target(context.target, context.port)
        outcome = fetch_with_redirects(context, target, follow_redirects=True)
        response = outcome.response
        if response is None:
            raise ToolExecutionError(outcome.error or "No HTTP response received")

        templates = context.parameters.get("templates") or sorted(SAFE_TEMPLATES)
        findings: list[dict[str, Any]] = []

        if "security_headers" in templates:
            required = [
                "content-security-policy",
                "x-content-type-options",
                "x-frame-options",
                "referrer-policy",
            ]
            if target.scheme == "https":
                required.append("strict-transport-security")
            missing = [header for header in required if header not in response.headers]
            if missing:
                findings.append(
                    {
                        "template": "security_headers",
                        "title": "Missing security headers",
                        "severity": "low",
                        "details": {"missing": missing},
                    }
                )

        if "server_disclosure" in templates:
            disclosed = {
                header: response.headers[header]
                for header in ("server", "x-powered-by")
                if header in response.headers
            }
            if disclosed:
                findings.append(
                    {
                        "template": "server_disclosure",
                        "title": "Server software disclosure",
                        "severity": "info",
                        "details": disclosed,
                    }
                )

        if "cookie_flags" in templates:
            for key, value in response.header_items:
                if key.lower() != "set-cookie":
                    continue
                cookie_name = value.split("=", 1)[0].strip() or "cookie"
                attributes = {
                    part.strip().lower().split("=", 1)[0]
                    for part in value.split(";")[1:]
                    if part.strip()
                }
                missing_flags: list[str] = []
                if "secure" not in attributes:
                    missing_flags.append("Secure")
                if "httponly" not in attributes:
                    missing_flags.append("HttpOnly")
                if "samesite" not in attributes:
                    missing_flags.append("SameSite")
                if missing_flags:
                    findings.append(
                        {
                            "template": "cookie_flags",
                            "title": "Cookie missing security flags",
                            "severity": "low",
                            "details": {"cookie": cookie_name, "missing": missing_flags},
                        }
                    )

        summary = {
            "target": target.display_url,
            "final_url": response.url,
            "status_code": response.status_code,
            "templates_run": templates,
            "findings": findings,
            "redirects": outcome.redirects,
            "blocked_redirect": outcome.blocked_redirect,
        }
        raw = json.dumps(summary, indent=2, sort_keys=True).encode("utf-8")
        scheme_name = "https" if target.scheme == "https" else "http"
        return ToolResult(
            summary=summary,
            raw_output=raw,
            raw_filename="vuln_scan.json",
            evidence_kind="vuln_scan",
            assets=[target_asset_observation(context)],
            services=[
                ServiceObservation(
                    port=target.port,
                    protocol="tcp",
                    name=scheme_name,
                    product=response.headers.get("server"),
                    details={"status_code": response.status_code},
                )
            ],
        )
