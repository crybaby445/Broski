"""Nikto adapter: approval-gated web server review with fixed tuning and text output."""

from __future__ import annotations

import re
from typing import Any

from broski.tools.adapters.external import (
    check_external_tool_version,
    target_http_target,
)
from broski.tools.base import (
    FindingObservation,
    ServiceObservation,
    ToolAdapter,
    ToolContext,
    ToolExecutionError,
    ToolResult,
    target_asset_observation,
)
from broski.tools.runner import run_command

_FINDING_RE = re.compile(r"^\+\s+\[(\d+)\]\s+(\S+):\s+(.*)$")


class NiktoAdapter(ToolAdapter):
    method = "nikto"

    def execute(self, context: ToolContext) -> ToolResult:
        target = target_http_target(context)
        version_line = check_external_tool_version(
            context,
            binary=context.settings.nikto_path,
            label="nikto",
            expected_version=context.settings.nikto_expected_version,
            version_args=("-Version",),
        )
        timeout_seconds = max(1, int(context.settings.http_timeout_seconds))
        argv = [
            context.settings.nikto_path,
            "-host",
            target.display_url,
            "-nointeractive",
            "-maxtime",
            f"{context.settings.nikto_maxtime_seconds}s",
            "-timeout",
            str(timeout_seconds),
            "-Tuning",
            "123b",
            "-ask",
            "no",
            "-useragent",
            "broski-ai-recon/0.1.0",
        ]
        result = run_command(
            argv,
            cwd=context.workspace,
            timeout_seconds=context.settings.command_timeout_seconds,
            max_output_bytes=context.settings.max_output_bytes,
        )
        stderr_preview = result.stderr.decode("utf-8", errors="replace")[:500]
        if result.timed_out:
            raise ToolExecutionError("nikto timed out")
        if result.returncode != 0:
            raise ToolExecutionError(
                f"nikto exited with code {result.returncode}: {stderr_preview}"
            )
        text = result.stdout.decode("utf-8", errors="replace")
        findings: list[dict[str, Any]] = []
        observations: list[FindingObservation] = []
        seen: set[tuple[str, str]] = set()
        for line in text.splitlines():
            match = _FINDING_RE.match(line.strip())
            if not match:
                continue
            item_id, path, message = match.groups()
            key = (item_id, path)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                {
                    "id": item_id,
                    "path": path,
                    "message": message.strip(),
                }
            )
            observations.append(
                FindingObservation(
                    title=f"Nikto {item_id}: {path}",
                    description=message.strip()[:2000],
                    severity="info",
                    details={"scanner": "nikto", "item_id": item_id, "path": path},
                )
            )
        summary = {
            "target_url": target.display_url,
            "tool_version": version_line,
            "findings": findings,
            "finding_count": len(findings),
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
            raw_filename="nikto.txt",
            evidence_kind="nikto_text",
            assets=[target_asset_observation(context)],
            services=[
                ServiceObservation(
                    port=target.port,
                    protocol="tcp",
                    name=scheme_name,
                    details={"scanner": "nikto", "finding_count": len(findings)},
                )
            ],
            findings=observations,
        )
