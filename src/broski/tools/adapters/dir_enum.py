"""Safe directory/endpoint discovery adapter over a small built-in path list."""

from __future__ import annotations

import json
import time
from typing import Any

from broski.core.errors import ValidationError
from broski.tools.adapters.common import (
    baseline_signature,
    detect_https_target,
    is_catch_all_match,
    response_body_hash,
)
from broski.tools.base import (
    ServiceObservation,
    ToolAdapter,
    ToolContext,
    ToolExecutionError,
    ToolResult,
    target_asset_observation,
)
from broski.tools.http_client import HttpTarget, fetch_pinned, parse_http_target

DEFAULT_PATHS: tuple[str, ...] = (
    "robots.txt",
    ".well-known/security.txt",
    "admin",
    "login",
    "server-status",
)


class DirEnumAdapter(ToolAdapter):
    method = "dir_enum"

    def validate_parameters(self, parameters: dict[str, Any]) -> dict[str, Any]:
        unknown = set(parameters) - {"paths"}
        if unknown:
            raise ValidationError(
                f"Unknown dir_enum parameters: {sorted(unknown)}", code="invalid_parameters"
            )
        if "paths" not in parameters or parameters["paths"] is None:
            return {}
        raw_paths = parameters["paths"]
        if not isinstance(raw_paths, list) or not all(
            isinstance(item, str) for item in raw_paths
        ):
            raise ValidationError("paths must be a list of strings", code="invalid_parameters")
        if len(raw_paths) > 50:
            raise ValidationError(
                "paths may contain at most 50 entries", code="invalid_parameters"
            )
        cleaned: list[str] = []
        for raw in raw_paths:
            candidate = raw.strip().lstrip("/")
            if (
                not candidate
                or "://" in candidate
                or ".." in candidate
                or len(candidate) > 128
                or any(ch.isspace() or ord(ch) < 32 for ch in candidate)
            ):
                raise ValidationError(
                    f"Invalid discovery path '{raw}'", code="invalid_parameters"
                )
            if candidate not in cleaned:
                cleaned.append(candidate)
        return {"paths": cleaned}

    def execute(self, context: ToolContext) -> ToolResult:
        target = detect_https_target(
            context, parse_http_target(context.target, context.port)
        )
        configured_paths = context.parameters.get("paths")
        paths = list(configured_paths) if configured_paths else list(DEFAULT_PATHS)
        paths = paths[: context.settings.max_dir_paths]
        if not context.resolved_ips:
            raise ToolExecutionError("No resolved IP available for directory discovery")
        resolved_ip = context.resolved_ips[0]

        rate_limit = context.limits.get("max_rate_per_second")
        sleep_interval = (
            1.0 / float(rate_limit)
            if isinstance(rate_limit, int | float) and rate_limit > 0
            else 0.0
        )
        base_path = target.path.rstrip("/")
        baseline = baseline_signature(
            context,
            HttpTarget(
                scheme=target.scheme,
                host=target.host,
                port=target.port,
                path=base_path or "/",
            ),
        )
        entries: list[dict[str, Any]] = []
        discovered: list[dict[str, Any]] = []
        catch_all_filtered: list[dict[str, Any]] = []
        for index, path in enumerate(paths):
            if index > 0 and sleep_interval > 0:
                time.sleep(sleep_interval)
            request_path = f"{base_path}/{path}" if base_path else f"/{path}"
            request_target = HttpTarget(
                scheme=target.scheme,
                host=target.host,
                port=target.port,
                path=request_path,
            )
            response = fetch_pinned(
                request_target,
                resolved_ip=resolved_ip,
                timeout=context.settings.http_timeout_seconds,
                max_body_bytes=min(context.settings.max_http_body_bytes, 65536),
            )
            entry = {
                "path": request_path,
                "status_code": response.status_code,
                "bytes": len(response.body),
                "location": response.headers.get("location"),
            }
            entries.append(entry)
            if response.status_code == 404:
                continue
            if is_catch_all_match(
                status_code=response.status_code,
                length=len(response.body),
                baseline=baseline,
                body_hash=response_body_hash(response.body),
            ):
                catch_all_filtered.append(entry)
                continue
            discovered.append(entry)

        summary = {
            "base_url": target.display_url,
            "paths_tested": len(entries),
            "discovered": discovered,
            "discovered_count": len(discovered),
            "catch_all_filtered": catch_all_filtered,
            "catch_all_filtered_count": len(catch_all_filtered),
            "baseline": {
                "status_code": baseline.status_code,
                "content_length": baseline.content_length,
            },
            "requests": entries,
        }
        raw = json.dumps(summary, indent=2, sort_keys=True).encode("utf-8")
        scheme_name = "https" if target.scheme == "https" else "http"
        return ToolResult(
            summary=summary,
            raw_output=raw,
            raw_filename="dir_enum.json",
            evidence_kind="dir_enum",
            assets=[target_asset_observation(context)],
            services=[
                ServiceObservation(
                    port=target.port,
                    protocol="tcp",
                    name=scheme_name,
                    details={"discovered_count": len(discovered)},
                )
            ],
        )
