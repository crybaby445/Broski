"""WhatWeb adapter: passive web technology fingerprinting with JSON log output."""

from __future__ import annotations

import json
from typing import Any

from broski.tools.adapters.external import (
    check_external_tool_version,
    normalize_url_host_port,
    target_http_target,
)
from broski.tools.adapters.fingerprint import derive_product_version
from broski.tools.base import (
    ServiceObservation,
    ToolAdapter,
    ToolContext,
    ToolExecutionError,
    ToolResult,
    target_asset_observation,
)
from broski.tools.runner import run_command


class WhatwebAdapter(ToolAdapter):
    method = "whatweb"

    def execute(self, context: ToolContext) -> ToolResult:
        target = target_http_target(context)
        version_line = check_external_tool_version(
            context,
            binary=context.settings.whatweb_path,
            label="whatweb",
            expected_version=context.settings.whatweb_expected_version,
            version_args=("--version",),
        )
        log_path = context.workspace / "whatweb.json"
        argv = [
            context.settings.whatweb_path,
            "--no-errors",
            "--color=never",
            "--aggression=1",
            f"--log-json={log_path}",
            target.display_url,
        ]
        result = run_command(
            argv,
            cwd=context.workspace,
            timeout_seconds=context.settings.command_timeout_seconds,
            max_output_bytes=context.settings.max_output_bytes,
        )
        stderr_preview = result.stderr.decode("utf-8", errors="replace")[:500]
        if result.timed_out:
            raise ToolExecutionError("whatweb timed out")
        if result.returncode != 0:
            raise ToolExecutionError(
                f"whatweb exited with code {result.returncode}: {stderr_preview}"
            )
        raw_bytes = log_path.read_bytes() if log_path.is_file() else result.stdout
        warnings: list[str] = []
        if result.output_truncated:
            warnings.append("output truncated at max_output_bytes")
        try:
            parsed = json.loads(raw_bytes.decode("utf-8", errors="replace"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ToolExecutionError("whatweb produced invalid JSON output") from exc
        entries = parsed if isinstance(parsed, list) else [parsed]
        expected_host = context.host.lower()
        results: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            target_url = entry.get("target")
            if not isinstance(target_url, str):
                target_url = target.display_url
            host, port = normalize_url_host_port(target_url)
            if host != expected_host or (port is not None and port != target.port):
                skipped.append({"url": target_url, "reason": "out_of_scope_host_or_port"})
                continue
            plugins_raw = entry.get("plugins")
            technologies: list[str] = []
            plugin_details: dict[str, list[str]] = {}
            if isinstance(plugins_raw, dict):
                for name, data in plugins_raw.items():
                    if not isinstance(name, str):
                        continue
                    technologies.append(name)
                    values: list[str] = []
                    if isinstance(data, dict):
                        for key in ("string", "version", "module"):
                            raw_values = data.get(key)
                            if isinstance(raw_values, list):
                                values.extend(
                                    str(value)
                                    for value in raw_values
                                    if isinstance(value, str)
                                )
                    if values:
                        plugin_details[name] = values[:10]
            results.append(
                {
                    "url": target_url,
                    "target": target_url,
                    "status_code": entry.get("http_status")
                    if isinstance(entry.get("http_status"), int)
                    else None,
                    "technology": technologies,
                    "plugins": plugin_details,
                }
            )
        summary = {
            "target_url": target.display_url,
            "tool_version": version_line,
            "results": results,
            "result_count": len(results),
            "skipped_out_of_scope": skipped,
            "warnings": warnings,
            "output_truncated": result.output_truncated,
            "stderr_preview": stderr_preview,
            "command": result.argv,
        }
        all_values = [
            value
            for values in (plugin_details.get("Title") or [])
            for value in [values]
        ]
        for entry in results:
            all_values.extend(entry.get("technology") or [])
            for values in (entry.get("plugins") or {}).values():
                if isinstance(values, list):
                    all_values.extend(str(item) for item in values)
        product, version = derive_product_version(" ".join(all_values))
        summary["product"] = product
        summary["version"] = version
        scheme_name = "https" if target.scheme == "https" else "http"
        return ToolResult(
            summary=summary,
            raw_output=raw_bytes,
            raw_filename="whatweb.json",
            evidence_kind="whatweb_json",
            assets=[target_asset_observation(context)],
            services=[
                ServiceObservation(
                    port=target.port,
                    protocol="tcp",
                    name=scheme_name,
                    product=product,
                    version=version,
                    details={
                        "fingerprint_tool": "whatweb",
                        "technologies": (
                            results[0]["technology"] if results else []
                        ),
                    },
                )
            ],
        )
