"""WPScan adapter: approval-gated WordPress surface analysis with JSON output."""

from __future__ import annotations

import json
from typing import Any

from broski.tools.adapters.external import (
    check_external_tool_version,
    normalize_url_host_port,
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


class WpscanAdapter(ToolAdapter):
    method = "wpscan"

    def execute(self, context: ToolContext) -> ToolResult:
        target = target_http_target(context)
        version_line = check_external_tool_version(
            context,
            binary=context.settings.wpscan_path,
            label="wpscan",
            expected_version=context.settings.wpscan_expected_version,
            version_args=("--version",),
        )
        timeout_seconds = max(1, int(context.settings.http_timeout_seconds))
        argv = [
            context.settings.wpscan_path,
            "--url",
            target.display_url,
            "--format",
            "json",
            "--no-banner",
            "--no-update",
            "--stealthy",
            "--disable-tls-checks",
            "--max-threads",
            str(context.settings.wpscan_max_threads),
            "--request-timeout",
            str(timeout_seconds),
            "--connect-timeout",
            str(timeout_seconds),
        ]
        result = run_command(
            argv,
            cwd=context.workspace,
            timeout_seconds=context.settings.command_timeout_seconds,
            max_output_bytes=context.settings.max_output_bytes,
        )
        stderr_preview = result.stderr.decode("utf-8", errors="replace")[:500]
        if result.timed_out:
            raise ToolExecutionError("wpscan timed out")
        if result.returncode != 0:
            raise ToolExecutionError(
                f"wpscan exited with code {result.returncode}: {stderr_preview}"
            )
        raw_text = result.stdout.decode("utf-8", errors="replace")
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ToolExecutionError("wpscan returned invalid JSON") from exc
        if not isinstance(data, dict):
            raise ToolExecutionError("wpscan JSON must be an object")
        target_url = data.get("target_url") or target.display_url
        host, port = normalize_url_host_port(str(target_url))
        if host is not None and (
            host != context.host.lower() or (port is not None and port != target.port)
        ):
            raise ToolExecutionError("wpscan returned an out-of-scope target")

        version_block = data.get("version")
        wordpress_version = (
            version_block.get("number")
            if isinstance(version_block, dict)
            and isinstance(version_block.get("number"), str)
            else None
        )
        plugin_names = _names(data.get("plugins"))
        theme_names = _names(data.get("themes"))
        user_names = _names(data.get("users"))
        interesting = [
            item.get("to_s") if isinstance(item, dict) else str(item)
            for item in (data.get("interesting_findings") or [])
        ] if isinstance(data.get("interesting_findings"), list) else []
        summary = {
            "target_url": target.display_url,
            "tool_version": version_line,
            "wordpress_version": wordpress_version,
            "plugin_names": plugin_names,
            "theme_names": theme_names,
            "user_names": user_names,
            "interesting_findings": interesting[:50],
            "vulnerability_count": len(data.get("vulnerabilities") or {})
            if isinstance(data.get("vulnerabilities"), dict)
            else 0,
            "warnings": ["output truncated at max_output_bytes"]
            if result.output_truncated
            else [],
            "stderr_preview": stderr_preview,
            "command": result.argv,
        }
        scheme_name = "https" if target.scheme == "https" else "http"
        return ToolResult(
            summary=summary,
            raw_output=result.stdout,
            raw_filename="wpscan.json",
            evidence_kind="wpscan_json",
            assets=[target_asset_observation(context)],
            services=[
                ServiceObservation(
                    port=target.port,
                    protocol="tcp",
                    name=scheme_name,
                    product="WordPress" if wordpress_version else None,
                    version=wordpress_version,
                    details={
                        "scanner": "wpscan",
                        "plugins": plugin_names,
                        "themes": theme_names,
                    },
                )
            ],
        )


def _names(raw: Any) -> list[str]:
    if isinstance(raw, dict):
        return [str(key) for key in list(raw.keys())[:100]]
    if isinstance(raw, list):
        return [str(item) for item in raw[:100]]
    return []
