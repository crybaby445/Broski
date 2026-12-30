"""Nikto adapter: approval-gated web server review with fixed tuning and text output."""

from __future__ import annotations

import re
from typing import Any

from broski.tools.adapters.external import (
    check_external_tool_version,
    target_http_target,
)
from broski.tools.adapters.fingerprint import derive_product_version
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


def _nikto_severity(message: str) -> tuple[str, str | None]:
    lowered = message.lower()
    if any(
        token in lowered
        for token in (
            "put' allows clients",
            "http method 'put'",
            "file upload",
            "remote code execution",
            "command execution",
            "sql injection",
        )
    ):
        return "high", "CWE-434"
    if any(
        token in lowered
        for token in (
            "manager",
            "host-manager",
            "directory listing",
            "authentication bypass",
        )
    ):
        return "medium", "CWE-284"
    if any(
        token in lowered
        for token in (
            "missing",
            "not set",
            "deprecated",
            "information disclosure",
            "documentation",
            "examples",
        )
    ):
        return "low", "CWE-200"
    return "info", None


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
        command_timeout = max(
            5.0,
            min(
                float(context.settings.command_timeout_seconds),
                float(context.settings.nikto_command_timeout_seconds),
            ),
        )
        maxtime_seconds = max(
            1,
            min(
                int(context.settings.nikto_maxtime_seconds),
                max(1, int(command_timeout) - 2),
            ),
        )
        argv = [
            context.settings.nikto_path,
            "-host",
            target.display_url,
            "-nointeractive",
            "-maxtime",
            f"{maxtime_seconds}s",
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
            timeout_seconds=command_timeout,
            max_output_bytes=context.settings.max_output_bytes,
        )
        stderr_preview = result.stderr.decode("utf-8", errors="replace")[:500]
        if result.timed_out:
            raise ToolExecutionError(
                f"nikto timed out after {int(command_timeout)}s"
            )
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
            severity, cwe = _nikto_severity(message)
            observations.append(
                FindingObservation(
                    title=f"Nikto {item_id}: {path}",
                    description=message.strip()[:2000],
                    severity=severity,
                    cwe=cwe,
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
        product, version = derive_product_version(
            " ".join(str(item.get("message") or "") for item in findings)
        )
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
                    product=product,
                    version=version,
                    details={"scanner": "nikto", "finding_count": len(findings)},
                )
            ],
            findings=observations,
        )
