"""Feroxbuster adapter: allowlisted content discovery with JSON output."""

from __future__ import annotations

import json
from typing import Any

from broski.tools.adapters.common import (
    baseline_signature,
    is_catch_all_match,
)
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


class FeroxbusterAdapter(ToolAdapter):
    method = "feroxbuster"

    def execute(self, context: ToolContext) -> ToolResult:
        target = target_http_target(context)
        baseline = baseline_signature(context, target)
        wordlist = resolve_repo_path(context.settings.feroxbuster_wordlist)
        if not wordlist.is_file() or wordlist.stat().st_size == 0:
            raise ToolExecutionError(f"feroxbuster wordlist not found or empty: {wordlist}")
        version_line = check_external_tool_version(
            context,
            binary=context.settings.feroxbuster_path,
            label="feroxbuster",
            expected_version=context.settings.feroxbuster_expected_version,
            version_args=("--version",),
        )
        rate = effective_limit(
            context.settings.feroxbuster_rate_limit,
            context.limits.get("max_rate_per_second"),
        )
        threads = effective_limit(
            context.settings.feroxbuster_concurrency,
            context.limits.get("max_concurrency"),
        )
        output_path = context.workspace / "feroxbuster.jsonl"
        timeout_seconds = max(1, int(context.settings.http_timeout_seconds))
        argv = [
            context.settings.feroxbuster_path,
            "--url",
            target.display_url,
            "--wordlist",
            str(wordlist),
            "--json",
            "--silent",
            "--no-state",
            "--no-recursion",
            "--depth",
            "1",
            "--threads",
            str(threads),
            "--rate-limit",
            str(rate),
            "--status-codes",
            "200,204,301,302,307,401,403,405",
            "--timeout",
            str(timeout_seconds),
            "--output",
            str(output_path),
        ]
        result = run_command(
            argv,
            cwd=context.workspace,
            timeout_seconds=context.settings.command_timeout_seconds,
            max_output_bytes=context.settings.max_output_bytes,
        )
        stderr_preview = result.stderr.decode("utf-8", errors="replace")[:500]
        if result.timed_out:
            raise ToolExecutionError("feroxbuster timed out")
        if result.returncode != 0:
            raise ToolExecutionError(
                f"feroxbuster exited with code {result.returncode}: {stderr_preview}"
            )
        raw_bytes = output_path.read_bytes() if output_path.is_file() else result.stdout
        entries, warnings = [], []
        for line in raw_bytes.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                warnings.append("invalid JSON line ignored")
                continue
            if isinstance(parsed, dict):
                entries.append(parsed)
        if result.output_truncated:
            warnings.append("output truncated at max_output_bytes")

        expected_host = context.host.lower()
        discovered: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        catch_all_filtered: list[dict[str, Any]] = []
        seen_urls: set[str] = set()
        for entry in entries:
            if entry.get("type") != "response":
                continue
            url = entry.get("url")
            if not isinstance(url, str) or not url:
                continue
            host, port = normalize_url_host_port(url)
            if host != expected_host or (port is not None and port != target.port):
                skipped.append({"url": url, "reason": "out_of_scope_host_or_port"})
                continue
            if url in seen_urls:
                continue
            seen_urls.add(url)
            headers = entry.get("headers")
            content_type = (
                headers.get("content-type")
                if isinstance(headers, dict)
                else None
            )
            raw_status = entry.get("status")
            raw_length = entry.get("content_length")
            status_code: int | None = (
                raw_status
                if isinstance(raw_status, int) and not isinstance(raw_status, bool)
                else None
            )
            content_length: int | None = (
                raw_length
                if isinstance(raw_length, int) and not isinstance(raw_length, bool)
                else None
            )
            item = {
                "url": url,
                "path": entry.get("path") if isinstance(entry.get("path"), str) else None,
                "status_code": status_code,
                "length": content_length,
                "content_type": content_type
                if isinstance(content_type, str)
                else None,
            }
            if is_catch_all_match(
                status_code=status_code,
                length=content_length,
                baseline=baseline,
            ):
                catch_all_filtered.append(item)
                continue
            discovered.append(item)
        summary = {
            "target_url": target.display_url,
            "tool_version": version_line,
            "wordlist": str(wordlist),
            "rate_limit": rate,
            "threads": threads,
            "discovered": discovered,
            "discovered_count": len(discovered),
            "skipped_out_of_scope": skipped,
            "catch_all_filtered": catch_all_filtered,
            "catch_all_filtered_count": len(catch_all_filtered),
            "baseline": {
                "status_code": baseline.status_code,
                "content_length": baseline.content_length,
            },
            "jsonl_entries": len(entries),
            "warnings": warnings,
            "output_truncated": result.output_truncated,
            "stderr_preview": stderr_preview,
            "command": result.argv,
        }
        scheme_name = "https" if target.scheme == "https" else "http"
        return ToolResult(
            summary=summary,
            raw_output=raw_bytes,
            raw_filename="feroxbuster.jsonl",
            evidence_kind="feroxbuster_json",
            assets=[target_asset_observation(context)],
            services=[
                ServiceObservation(
                    port=target.port,
                    protocol="tcp",
                    name=scheme_name,
                    details={
                        "fuzzer": "feroxbuster",
                        "discovered_paths": len(discovered),
                    },
                )
            ],
        )
