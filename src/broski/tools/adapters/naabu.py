"""naabu adapter: scope-limited port discovery with JSONL output."""

from __future__ import annotations

from typing import Any

from broski.tools.adapters.external import (
    check_external_tool_version,
    effective_limit,
    parse_jsonl_output,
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


class NaabuAdapter(ToolAdapter):
    method = "naabu"

    def execute(self, context: ToolContext) -> ToolResult:
        version_line = check_external_tool_version(
            context,
            binary=context.settings.naabu_path,
            label="naabu",
            expected_version=context.settings.naabu_expected_version,
        )
        rate = effective_limit(
            context.settings.naabu_rate_limit,
            context.limits.get("max_rate_per_second"),
        )
        concurrency = effective_limit(
            context.settings.naabu_concurrency,
            context.limits.get("max_concurrency"),
        )
        argv = [
            context.settings.naabu_path,
            "-host",
            context.host,
            "-json",
            "-silent",
            "-nc",
            "-duc",
            "-rate",
            str(rate),
            "-c",
            str(concurrency),
        ]
        if context.port is not None:
            argv.extend(["-p", str(context.port)])
        else:
            argv.extend(["-top-ports", str(context.settings.naabu_top_ports)])
        result = run_command(
            argv,
            cwd=context.workspace,
            timeout_seconds=context.settings.command_timeout_seconds,
            max_output_bytes=context.settings.max_output_bytes,
        )
        stderr_preview = result.stderr.decode("utf-8", errors="replace")[:500]
        if result.timed_out:
            raise ToolExecutionError("naabu timed out")
        if result.returncode != 0:
            raise ToolExecutionError(
                f"naabu exited with code {result.returncode}: {stderr_preview}"
            )
        entries, warnings = parse_jsonl_output(result.stdout)
        if result.output_truncated:
            warnings.append("output truncated at max_output_bytes")

        expected_host = context.host.lower()
        ports: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        seen_ports: set[tuple[int, str]] = set()
        for entry in entries:
            host_raw = entry.get("host") or entry.get("input")
            if isinstance(host_raw, str) and host_raw.lower().rstrip(".") != expected_host:
                skipped.append(
                    {"host": host_raw, "reason": "out_of_scope_host"}
                )
                continue
            port_raw = entry.get("port")
            if isinstance(port_raw, bool) or not isinstance(port_raw, int | str):
                continue
            try:
                port = int(port_raw)
            except (TypeError, ValueError):
                continue
            if not 1 <= port <= 65535:
                continue
            if context.port is not None and port != context.port:
                skipped.append({"port": port, "reason": "out_of_scope_port"})
                continue
            protocol = str(entry.get("protocol") or "tcp").lower()
            key = (port, protocol)
            if key in seen_ports:
                continue
            seen_ports.add(key)
            ports.append(
                {
                    "host": expected_host,
                    "port": port,
                    "protocol": protocol,
                    "tls": bool(entry.get("tls", False)),
                }
            )

        scheme_name = "https" if context.port == 443 else "http"
        summary = {
            "host": context.host,
            "tool_version": version_line,
            "rate_limit": rate,
            "concurrency": concurrency,
            "ports": ports,
            "port_count": len(ports),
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
            raw_filename="naabu.jsonl",
            evidence_kind="naabu_json",
            assets=[target_asset_observation(context)],
            services=[
                ServiceObservation(
                    port=item["port"],
                    protocol=item["protocol"],
                    name=scheme_name if item["port"] in (80, 443) else None,
                    details={"scanner": "naabu", "tls": item["tls"]},
                )
                for item in ports
            ],
        )
