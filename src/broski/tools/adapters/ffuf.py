"""ffuf adapter: allowlisted wordlist discovery with JSONL output and scope filter."""

from __future__ import annotations

import base64
import binascii
from typing import Any

from broski.tools.adapters.common import (
    baseline_signature,
    is_catch_all_match,
)
from broski.tools.adapters.external import (
    check_external_tool_version,
    effective_limit,
    normalize_url_host_port,
    parse_jsonl_output,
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


def _decode_fuzz_value(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        decoded = base64.b64decode(value, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return value
    return decoded if decoded else value


class FfufAdapter(ToolAdapter):
    method = "ffuf"

    def execute(self, context: ToolContext) -> ToolResult:
        target = target_http_target(context)
        baseline = baseline_signature(context, target)
        wordlist = resolve_repo_path(context.settings.ffuf_wordlist)
        if not wordlist.is_file() or wordlist.stat().st_size == 0:
            raise ToolExecutionError(f"ffuf wordlist not found or empty: {wordlist}")
        version_line = check_external_tool_version(
            context,
            binary=context.settings.ffuf_path,
            label="ffuf",
            expected_version=context.settings.ffuf_expected_version,
            version_args=("-V",),
        )
        rate = effective_limit(
            context.settings.ffuf_rate_limit,
            context.limits.get("max_rate_per_second"),
        )
        threads = effective_limit(
            context.settings.ffuf_concurrency,
            context.limits.get("max_concurrency"),
        )
        fuzz_url = f"{target.display_url.rstrip('/')}/FUZZ"
        argv = [
            context.settings.ffuf_path,
            "-u",
            fuzz_url,
            "-w",
            str(wordlist),
            "-json",
            "-s",
            "-noninteractive",
            "-rate",
            str(rate),
            "-t",
            str(threads),
            "-mc",
            "200,204,301,302,307,401,403,405",
        ]
        result = run_command(
            argv,
            cwd=context.workspace,
            timeout_seconds=context.settings.command_timeout_seconds,
            max_output_bytes=context.settings.max_output_bytes,
        )
        stderr_preview = result.stderr.decode("utf-8", errors="replace")[:500]
        if result.timed_out:
            raise ToolExecutionError("ffuf timed out")
        if result.returncode != 0:
            raise ToolExecutionError(
                f"ffuf exited with code {result.returncode}: {stderr_preview}"
            )
        entries, warnings = parse_jsonl_output(result.stdout)
        if result.output_truncated:
            warnings.append("output truncated at max_output_bytes")

        expected_host = context.host.lower()
        discovered: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        catch_all_filtered: list[dict[str, Any]] = []
        seen_urls: set[str] = set()
        for entry in entries:
            url = entry.get("url")
            if not isinstance(url, str) or not url:
                continue
            host, endpoint_port = normalize_url_host_port(url)
            if host != expected_host or (
                endpoint_port is not None and endpoint_port != target.port
            ):
                skipped.append({"url": url, "reason": "out_of_scope_host_or_port"})
                continue
            if url in seen_urls:
                continue
            seen_urls.add(url)
            input_obj = entry.get("input")
            fuzz_raw = (
                input_obj.get("FUZZ")
                if isinstance(input_obj, dict)
                else entry.get("fuzz")
            )
            fuzz_value = _decode_fuzz_value(fuzz_raw)
            status = entry.get("status")
            length = entry.get("length")
            status_code: int | None = (
                status if isinstance(status, int) and not isinstance(status, bool) else None
            )
            content_length: int | None = (
                length if isinstance(length, int) and not isinstance(length, bool) else None
            )
            item = {
                "url": url,
                "path": f"/{fuzz_value}" if fuzz_value is not None else None,
                "status_code": status_code,
                "length": content_length,
                "content_type": entry.get("content-type")
                if isinstance(entry.get("content-type"), str)
                else entry.get("content_type"),
                "redirect_location": entry.get("redirectlocation")
                if isinstance(entry.get("redirectlocation"), str)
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
            raw_output=result.stdout,
            raw_filename="ffuf.jsonl",
            evidence_kind="ffuf_json",
            assets=[target_asset_observation(context)],
            services=[
                ServiceObservation(
                    port=target.port,
                    protocol="tcp",
                    name=scheme_name,
                    details={
                        "fuzzer": "ffuf",
                        "discovered_paths": len(discovered),
                    },
                )
            ],
        )
