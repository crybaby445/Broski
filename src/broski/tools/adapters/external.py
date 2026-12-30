"""Shared helpers for external-tool adapters (version checks, JSONL, target/limits)."""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from broski.tools.adapters.common import detect_https_target
from broski.tools.base import ToolContext, ToolExecutionError
from broski.tools.http_client import HttpTarget, parse_http_target
from broski.tools.runner import run_command

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def resolve_repo_path(configured: str) -> Path:
    path = Path(configured)
    if path.is_absolute():
        return path
    candidates = [Path.cwd() / path]
    for parent in Path(__file__).resolve().parents:
        candidates.append(parent / path)
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[0]


def check_external_tool_version(
    context: ToolContext,
    *,
    binary: str,
    label: str,
    expected_version: str | None,
    version_args: tuple[str, ...] = ("-version",),
) -> str:
    timeout = min(15.0, context.settings.command_timeout_seconds)
    try:
        result = run_command(
            [binary, *version_args],
            cwd=context.workspace,
            timeout_seconds=timeout,
            max_output_bytes=min(65_536, context.settings.max_output_bytes),
        )
    except ToolExecutionError:
        raise
    if result.timed_out:
        raise ToolExecutionError(f"{label} version check timed out")
    combined_raw = (
        result.stdout.decode("utf-8", errors="replace")
        + "\n"
        + result.stderr.decode("utf-8", errors="replace")
    )
    combined = _ANSI_RE.sub("", combined_raw).strip()
    if result.returncode not in (0, None):
        raise ToolExecutionError(
            f"{label} version check exited with {result.returncode}: {combined[:300]}"
        )
    lines = [line.strip() for line in combined.splitlines() if line.strip()]
    version_line = lines[0] if lines else ""
    if not version_line:
        raise ToolExecutionError(f"Could not determine {label} version")
    if expected_version and expected_version.strip():
        expected = expected_version.strip()
        if expected not in combined:
            raise ToolExecutionError(
                f"{label} version mismatch: expected '{expected}', got '{version_line}'"
            )
    return version_line


def parse_jsonl_output(data: bytes) -> tuple[list[dict[str, Any]], list[str]]:
    text = data.decode("utf-8", errors="replace")
    entries: list[dict[str, Any]] = []
    warnings: list[str] = []
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            warnings.append(f"line {line_number}: invalid JSON ignored")
            continue
        if isinstance(parsed, dict):
            entries.append(parsed)
        elif isinstance(parsed, list):
            for item in parsed:
                if isinstance(item, dict):
                    entries.append(item)
                else:
                    warnings.append(f"line {line_number}: non-object item ignored")
        else:
            warnings.append(f"line {line_number}: non-object JSON ignored")
    return entries, warnings


def target_http_target(context: ToolContext) -> HttpTarget:
    try:
        parsed = parse_http_target(context.target, context.port)
    except ToolExecutionError:
        raise
    except Exception as exc:
        raise ToolExecutionError(str(exc)) from exc
    return detect_https_target(context, parsed)


def effective_limit(configured: int, policy_value: Any) -> int:
    if (
        isinstance(policy_value, int | float)
        and not isinstance(policy_value, bool)
        and policy_value > 0
    ):
        return max(1, int(min(float(configured), float(policy_value))))
    return configured


def normalize_url_host_port(url: str) -> tuple[str | None, int | None]:
    try:
        parts = urlsplit(url)
    except ValueError:
        return None, None
    host = parts.hostname
    if not host:
        return None, None
    try:
        parsed_ip = ipaddress.ip_address(host)
    except ValueError:
        normalized_host = host.lower().rstrip(".")
    else:
        normalized_host = str(parsed_ip)
    try:
        port = parts.port
    except ValueError:
        return None, None
    if port is None:
        port = 443 if parts.scheme.lower() == "https" else 80
    return normalized_host, port
