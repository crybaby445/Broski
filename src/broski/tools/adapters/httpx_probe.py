"""ProjectDiscovery httpx adapter: HTTP probing/fingerprinting with JSONL output."""

from __future__ import annotations

from typing import Any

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


class HttpxAdapter(ToolAdapter):
    method = "httpx"

    def execute(self, context: ToolContext) -> ToolResult:
        target = target_http_target(context)
        version_line = check_external_tool_version(
            context,
            binary=context.settings.httpx_path,
            label="httpx",
            expected_version=context.settings.httpx_expected_version,
        )
        rate = effective_limit(
            context.settings.httpx_rate_limit,
            context.limits.get("max_rate_per_second"),
        )
        threads = effective_limit(
            context.settings.httpx_concurrency,
            context.limits.get("max_concurrency"),
        )
        argv = [
            context.settings.httpx_path,
            "-u",
            target.display_url,
            "-json",
            "-silent",
            "-nc",
            "-duc",
            "-rl",
            str(rate),
            "-t",
            str(threads),
        ]
        result = run_command(
            argv,
            cwd=context.workspace,
            timeout_seconds=context.settings.command_timeout_seconds,
            max_output_bytes=context.settings.max_output_bytes,
        )
        stderr_preview = result.stderr.decode("utf-8", errors="replace")[:500]
        if result.timed_out:
            raise ToolExecutionError("httpx probe timed out")
        if result.returncode != 0:
            raise ToolExecutionError(
                f"httpx exited with code {result.returncode}: {stderr_preview}"
            )
        entries, warnings = parse_jsonl_output(result.stdout)
        if result.output_truncated:
            warnings.append("output truncated at max_output_bytes")

        expected_host = context.host.lower()
        results: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        seen_urls: set[str] = set()
        for entry in entries:
            url = entry.get("url")
            host = entry.get("host")
            if isinstance(url, str) and url:
                parsed_host, parsed_port = normalize_url_host_port(url)
                if parsed_host != expected_host or (
                    parsed_port is not None and parsed_port != target.port
                ):
                    skipped.append({"url": url, "reason": "out_of_scope_host_or_port"})
                    continue
                if url in seen_urls:
                    continue
                seen_urls.add(url)
            elif isinstance(host, str) and host.lower() != expected_host:
                skipped.append({"host": host, "reason": "out_of_scope_host"})
                continue
            tech = entry.get("tech")
            results.append(
                {
                    "url": url if isinstance(url, str) else None,
                    "host": host if isinstance(host, str) else context.host,
                    "status_code": entry.get("status_code")
                    if isinstance(entry.get("status_code"), int)
                    else None,
                    "title": entry.get("title") if isinstance(entry.get("title"), str) else None,
                    "webserver": entry.get("webserver")
                    if isinstance(entry.get("webserver"), str)
                    else None,
                    "content_type": entry.get("content_type")
                    if isinstance(entry.get("content_type"), str)
                    else None,
                    "tech": tech if isinstance(tech, list) else [],
                }
            )

        webserver = next(
            (item["webserver"] for item in results if item.get("webserver")), None
        )
        scheme_name = "https" if target.scheme == "https" else "http"
        summary = {
            "target_url": target.display_url,
            "tool_version": version_line,
            "rate_limit": rate,
            "threads": threads,
            "results": results,
            "result_count": len(results),
            "skipped_out_of_scope": skipped,
            "jsonl_entries": len(entries),
            "warnings": warnings,
            "output_truncated": result.output_truncated,
            "stderr_preview": stderr_preview,
            "command": result.argv,
        }
        return ToolResult(
            summary=summary,
            raw_output=result.stdout,
            raw_filename="httpx.jsonl",
            evidence_kind="httpx_json",
            assets=[target_asset_observation(context)],
            services=[
                ServiceObservation(
                    port=target.port,
                    protocol="tcp",
                    name=scheme_name,
                    product=webserver,
                    details={"prober": "httpx", "results": len(results)},
                )
            ],
        )
