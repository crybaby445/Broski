"""Gobuster adapter: allowlisted directory/content discovery with text parsing."""

from __future__ import annotations

import re
from typing import Any

from broski.tools.adapters.external import (
    check_external_tool_version,
    effective_limit,
    normalize_url_host_port,
    resolve_repo_path,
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

_LINE_RE = re.compile(
    r"(https?://\S+)\s+\(Status:\s*(\d+)\)(?:\s+\[Size:\s*(\d+)\])?"
)


class GobusterAdapter(ToolAdapter):
    method = "gobuster"

    def execute(self, context: ToolContext) -> ToolResult:
        target = target_http_target(context)
        wordlist = resolve_repo_path(context.settings.gobuster_wordlist)
        if not wordlist.is_file() or wordlist.stat().st_size == 0:
            raise ToolExecutionError(f"gobuster wordlist not found or empty: {wordlist}")
        version_line = check_external_tool_version(
            context,
            binary=context.settings.gobuster_path,
            label="gobuster",
            expected_version=context.settings.gobuster_expected_version,
            version_args=("--version",),
        )
        threads = effective_limit(
            context.settings.gobuster_concurrency,
            context.limits.get("max_concurrency"),
        )
        output_path = context.workspace / "gobuster.txt"
        timeout_seconds = max(1, int(context.settings.http_timeout_seconds))
        argv = [
            context.settings.gobuster_path,
            "dir",
            "--url",
            target.display_url,
            "--wordlist",
            str(wordlist),
            "--output",
            str(output_path),
            "--no-error",
            "--no-color",
            "--no-progress",
            "--expanded",
            "--threads",
            str(threads),
            "--timeout",
            f"{timeout_seconds}s",
            "--status-codes",
            "200,204,301,302,307,401,403,405",
            "--status-codes-blacklist",
            "",
        ]
        result = run_command(
            argv,
            cwd=context.workspace,
            timeout_seconds=context.settings.command_timeout_seconds,
            max_output_bytes=context.settings.max_output_bytes,
        )
        stderr_preview = result.stderr.decode("utf-8", errors="replace")[:500]
        if result.timed_out:
            raise ToolExecutionError("gobuster timed out")
        if result.returncode != 0:
            raise ToolExecutionError(
                f"gobuster exited with code {result.returncode}: {stderr_preview}"
            )
        raw_bytes = output_path.read_bytes() if output_path.is_file() else result.stdout
        text = raw_bytes.decode("utf-8", errors="replace")
        expected_host = context.host.lower()
        discovered: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        seen_urls: set[str] = set()
        for match in _LINE_RE.finditer(text):
            url = match.group(1)
            status = int(match.group(2))
            size = int(match.group(3)) if match.group(3) else None
            host, port = normalize_url_host_port(url)
            if host != expected_host or (port is not None and port != target.port):
                skipped.append({"url": url, "reason": "out_of_scope_host_or_port"})
                continue
            if url in seen_urls:
                continue
            seen_urls.add(url)
            discovered.append(
                {
                    "url": url,
                    "path": url[len(target.display_url.rstrip("/")) :] or "/",
                    "status_code": status,
                    "length": size,
                }
            )
        warnings: list[str] = []
        if result.output_truncated:
            warnings.append("output truncated at max_output_bytes")
        summary = {
            "target_url": target.display_url,
            "tool_version": version_line,
            "wordlist": str(wordlist),
            "threads": threads,
            "discovered": discovered,
            "discovered_count": len(discovered),
            "skipped_out_of_scope": skipped,
            "warnings": warnings,
            "output_truncated": result.output_truncated,
            "stderr_preview": stderr_preview,
            "command": result.argv,
        }
        scheme_name = "https" if target.scheme == "https" else "http"
        return ToolResult(
            summary=summary,
            raw_output=raw_bytes,
            raw_filename="gobuster.txt",
            evidence_kind="gobuster_text",
            assets=[target_asset_observation(context)],
            services=[
                ServiceObservation(
                    port=target.port,
                    protocol="tcp",
                    name=scheme_name,
                    details={
                        "fuzzer": "gobuster",
                        "discovered_paths": len(discovered),
                    },
                )
            ],
        )
