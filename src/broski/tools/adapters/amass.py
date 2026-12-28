"""Amass adapter: passive subdomain discovery with text output."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from broski.tools.adapters.external import check_external_tool_version
from broski.tools.base import (
    ToolAdapter,
    ToolContext,
    ToolExecutionError,
    ToolResult,
    target_asset_observation,
)
from broski.tools.runner import run_command

_HOST_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$")


class AmassAdapter(ToolAdapter):
    method = "amass"

    def execute(self, context: ToolContext) -> ToolResult:
        try:
            ipaddress.ip_address(context.host)
        except ValueError:
            pass
        else:
            raise ToolExecutionError("amass requires a domain target, not an IP")
        version_line = check_external_tool_version(
            context,
            binary=context.settings.amass_path,
            label="amass",
            expected_version=context.settings.amass_expected_version,
            version_args=("-version",),
        )
        argv = [
            context.settings.amass_path,
            "enum",
            "-passive",
            "-d",
            context.host,
            "-silent",
            "-timeout",
            "5",
        ]
        result = run_command(
            argv,
            cwd=context.workspace,
            timeout_seconds=context.settings.command_timeout_seconds,
            max_output_bytes=context.settings.max_output_bytes,
        )
        stderr_preview = result.stderr.decode("utf-8", errors="replace")[:500]
        if result.timed_out:
            raise ToolExecutionError("amass timed out")
        if result.returncode != 0:
            raise ToolExecutionError(
                f"amass exited with code {result.returncode}: {stderr_preview}"
            )
        text = result.stdout.decode("utf-8", errors="replace")
        subdomains: list[dict[str, Any]] = []
        seen: set[str] = set()
        for raw_line in text.splitlines():
            line = raw_line.strip().lower().rstrip(".")
            if not line or not _HOST_RE.fullmatch(line):
                continue
            if "." not in line or line in seen:
                continue
            seen.add(line)
            subdomains.append({"host": line})
        warnings = ["output truncated at max_output_bytes"] if result.output_truncated else []
        summary = {
            "domain": context.host,
            "tool_version": version_line,
            "subdomains": subdomains,
            "subdomain_count": len(subdomains),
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
            raw_filename="amass.txt",
            evidence_kind="amass_text",
            assets=[target_asset_observation(context)],
        )
