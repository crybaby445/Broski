"""Safe Nuclei validation-profile adapter (non-intrusive templates only)."""

from __future__ import annotations

from typing import Any

from broski.core.errors import ValidationError
from broski.tools.adapters.nuclei import NucleiAdapter

_SAFE_TAGS = {"cve", "exposure", "misconfiguration", "headers", "ssl", "tech"}
_SAFE_SEVERITIES = {"info", "low", "medium", "high", "critical"}


class NucleiValidationAdapter(NucleiAdapter):
    method = "nuclei_validate"

    def validate_parameters(self, parameters: dict[str, Any]) -> dict[str, Any]:
        unknown = set(parameters) - {"tags", "severity"}
        if unknown:
            raise ValidationError(
                f"Unknown nuclei_validate parameters: {sorted(unknown)}",
                code="invalid_parameters",
            )
        normalized: dict[str, Any] = {}
        tags = parameters.get("tags")
        if tags is not None:
            raw = [
                part.strip().lower()
                for part in (tags.split(",") if isinstance(tags, str) else tags)
                if str(part).strip()
            ]
            filtered = [tag for tag in raw if tag in _SAFE_TAGS]
            if not filtered:
                raise ValidationError(
                    "nuclei_validate requires only safe tags", code="invalid_parameters"
                )
            normalized["tags"] = sorted(set(filtered))
        severities = parameters.get("severity")
        if severities is not None:
            raw = [
                part.strip().lower()
                for part in (severities.split(",") if isinstance(severities, str) else severities)
                if str(part).strip()
            ]
            filtered = [level for level in raw if level in _SAFE_SEVERITIES]
            if filtered:
                normalized["severity"] = filtered
        return normalized
