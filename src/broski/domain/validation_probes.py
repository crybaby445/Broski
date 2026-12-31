"""Build non-intrusive validation probe parameters from settings."""

from __future__ import annotations

from typing import Any

from broski.core.config import ValidationProbeSettings

_ALLOWED_TAGS = {"cve", "exposure", "misconfiguration", "headers", "ssl", "tech"}
_ALLOWED_SEVERITY = {"info", "low", "medium", "high", "critical"}


def safe_nuclei_parameters(
    settings: ValidationProbeSettings, *, severity: list[str] | None = None
) -> dict[str, Any]:
    tags = [tag for tag in settings.nuclei_tags if tag in _ALLOWED_TAGS]
    levels = [
        level
        for level in (severity if severity is not None else settings.nuclei_severity)
        if level in _ALLOWED_SEVERITY
    ]
    params: dict[str, Any] = {}
    if tags:
        params["tags"] = tags
    if levels:
        params["severity"] = levels
    return params


def validation_probes_enabled(settings: ValidationProbeSettings) -> bool:
    return bool(settings.enabled)
