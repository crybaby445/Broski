"""subfinder adapter: passive subdomain discovery with JSONL output."""

from __future__ import annotations

import ipaddress
from typing import Any

from broski.tools.adapters.external import (
    check_external_tool_version,
    parse_jsonl_output,
)
from broski.tools.base import (
    ToolAdapter,
    ToolContext,
    ToolExecutionError,
    ToolResult,
    target_asset_observation,
)
from broski.tools.runner import run_command


class SubfinderAdapter(ToolAdapter):
    method = "subfinder"

    def execute(self, context: ToolContext) -> ToolResult:
        try:
            ipaddress.ip_address(context.host)
        except ValueError:
            pass
        else:
            raise ToolExecutionError("subfinder requires a domain target, not an IP")
        version_line = check_external_tool_version(
            context,
            binary=context.settings.subfinder_path,
            label="subfinder",
            expected_version=context.settings.subfinder_expected_version,
        )
        argv = [
            context.settings.subfinder_path,
            "-d",
            context.host,
            "-json",
            "-silent",
            "-nc",
            "-duc",
        ]
        result = run_command(
            argv,
            cwd=context.workspace,
            timeout_seconds=context.settings.command_timeout_seconds,
            max_output_bytes=context.settings.max_output_bytes,
        )
        stderr_preview = result.stderr.decode("utf-8", errors="replace")[:500]
        if result.timed_out:
            raise ToolExecutionError("subfinder timed out")
        if result.returncode != 0:
            raise ToolExecutionError(
                f"subfinder exited with code {result.returncode}: {stderr_preview}"
            )
        entries, warnings = parse_jsonl_output(result.stdout)
        if result.output_truncated:
            warnings.append("output truncated at max_output_bytes")

        subdomains: list[dict[str, Any]] = []
        seen_hosts: set[str] = set()
        for entry in entries:
            host = entry.get("host") or entry.get("subdomain")
            if not isinstance(host, str) or not host.strip():
                continue
            normalized = host.strip().lower().rstrip(".")
            if normalized in seen_hosts:
                continue
            seen_hosts.add(normalized)
            subdomains.append(
                {
                    "host": normalized,
                    "source": entry.get("source") if isinstance(entry.get("source"), str) else None,
                    "ip": entry.get("ip") if isinstance(entry.get("ip"), str) else None,
                }
            )

        summary = {
            "domain": context.host,
            "tool_version": version_line,
            "subdomains": subdomains,
            "subdomain_count": len(subdomains),
            "jsonl_entries": len(entries),
            "warnings": warnings,
            "output_truncated": result.output_truncated,
            "stderr_preview": stderr_preview,
            "command": result.argv,
            "note": (
                "Subdomains are discovery leads only; scope/authorization still applies "
                "before testing."
            ),
        }
        return ToolResult(
            summary=summary,
            raw_output=result.stdout,
            raw_filename="subfinder.jsonl",
            evidence_kind="subfinder_json",
            assets=[target_asset_observation(context)],
        )
