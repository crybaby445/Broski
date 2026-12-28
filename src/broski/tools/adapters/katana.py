"""Katana adapter: pinned command, scoped JSONL endpoint discovery."""

from __future__ import annotations

from typing import Any

from broski.core.errors import ValidationError
from broski.tools.adapters.external import (
    check_external_tool_version,
    effective_limit,
    normalize_url_host_port,
    parse_jsonl_output,
    target_http_target,
)
from broski.tools.base import (
    ServiceObservation,
    ToolAdapter,
    ToolContext,
    ToolExecutionError,
    ToolResult,
    target_asset_observation,
)
from broski.tools.runner import run_command


class KatanaAdapter(ToolAdapter):
    method = "katana"

    def validate_parameters(self, parameters: dict[str, Any]) -> dict[str, Any]:
        unknown = set(parameters) - {"depth"}
        if unknown:
            raise ValidationError(
                f"Unknown katana parameters: {sorted(unknown)}", code="invalid_parameters"
            )
        normalized: dict[str, Any] = {}
        if "depth" in parameters:
            value = parameters["depth"]
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 5:
                raise ValidationError(
                    "depth must be an integer between 1 and 5",
                    code="invalid_parameters",
                )
            normalized["depth"] = value
        return normalized

    def execute(self, context: ToolContext) -> ToolResult:
        target = target_http_target(context)
        target_url = target.display_url
        version_line = check_external_tool_version(
            context,
            binary=context.settings.katana_path,
            label="katana",
            expected_version=context.settings.katana_expected_version,
        )
        requested_depth = int(context.parameters.get("depth", context.settings.katana_max_depth))
        depth = max(1, min(requested_depth, context.settings.katana_max_depth))
        rate = effective_limit(
            context.settings.katana_rate_limit,
            context.limits.get("max_rate_per_second"),
        )
        concurrency = effective_limit(
            context.settings.katana_concurrency,
            context.limits.get("max_concurrency"),
        )
        argv = [
            context.settings.katana_path,
            "-u",
            target_url,
            "-jsonl",
            "-silent",
            "-no-color",
            "-fs",
            "fqdn",
            "-d",
            str(depth),
            "-rl",
            str(rate),
            "-c",
            str(concurrency),
        ]
        result = run_command(
            argv,
            cwd=context.workspace,
            timeout_seconds=context.settings.command_timeout_seconds,
            max_output_bytes=context.settings.max_output_bytes,
        )
        stderr_preview = result.stderr.decode("utf-8", errors="replace")[:500]
        if result.timed_out:
            raise ToolExecutionError("katana timed out")
        if result.returncode != 0:
            raise ToolExecutionError(
                f"katana exited with code {result.returncode}: {stderr_preview}"
            )
        entries, warnings = parse_jsonl_output(result.stdout)
        if result.output_truncated:
            warnings.append("output truncated at max_output_bytes")

        expected_host = context.host.lower()
        endpoints: list[dict[str, Any]] = []
        seen_urls: set[str] = set()
        skipped: list[dict[str, Any]] = []
        for entry in entries:
            request_obj = entry.get("request")
            if not isinstance(request_obj, dict):
                request_obj = {}
            response_obj = entry.get("response")
            if not isinstance(response_obj, dict):
                response_obj = {}
            endpoint = (
                request_obj.get("endpoint")
                or entry.get("endpoint")
                or entry.get("url")
            )
            if not isinstance(endpoint, str) or not endpoint:
                continue
            host, endpoint_port = normalize_url_host_port(endpoint)
            if host != expected_host or (
                endpoint_port is not None and endpoint_port != target.port
            ):
                skipped.append(
                    {
                        "url": endpoint,
                        "reason": "out_of_scope_host_or_port",
                    }
                )
                continue
            if endpoint in seen_urls:
                continue
            seen_urls.add(endpoint)
            status = response_obj.get("status_code", entry.get("status_code"))
            method = request_obj.get("method", entry.get("method"))
            endpoints.append(
                {
                    "url": endpoint,
                    "status_code": status if isinstance(status, int) else None,
                    "method": method if isinstance(method, str) else "GET",
                }
            )

        summary = {
            "target_url": target_url,
            "tool_version": version_line,
            "depth": depth,
            "rate_limit": rate,
            "concurrency": concurrency,
            "endpoints": endpoints,
            "discovered_count": len(endpoints),
            "skipped_out_of_scope": skipped,
            "jsonl_entries": len(entries),
            "warnings": warnings,
            "output_truncated": result.output_truncated,
            "stderr_preview": stderr_preview,
            "command": result.argv,
        }
        scheme_name = "https" if target.scheme == "https" else "http"
        return ToolResult(
            summary=summary,
            raw_output=result.stdout,
            raw_filename="katana.jsonl",
            evidence_kind="katana_jsonl",
            assets=[target_asset_observation(context)],
            services=[
                ServiceObservation(
                    port=target.port,
                    protocol="tcp",
                    name=scheme_name,
                    details={
                        "crawler": "katana",
                        "discovered_endpoints": len(endpoints),
                    },
                )
            ],
        )
