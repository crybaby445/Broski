"""Nuclei template discovery and metadata catalog."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

_ALLOWED_SEVERITIES = ("info", "low", "medium", "high", "critical", "unknown")
_TEMPLATE_ID_RE = re.compile(r"^id:\s*['\"]?([^'\"\s#]+)", re.MULTILINE)


@dataclass(frozen=True)
class NucleiTemplateInfo:
    id: str
    name: str
    severity: str
    tags: list[str] = field(default_factory=list)
    description: str = ""
    path: str = ""


@dataclass(frozen=True)
class NucleiTemplateCatalog:
    templates_dir: str
    templates: list[NucleiTemplateInfo] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def read_template_id(path: Path) -> str | None:
    try:
        head = path.read_text(encoding="utf-8", errors="replace")[:16384]
    except OSError:
        return None
    match = _TEMPLATE_ID_RE.search(head)
    if match is None:
        return None
    template_id = match.group(1).strip()
    return template_id or None


def _normalize_tags(value: Any) -> list[str]:
    if isinstance(value, str):
        raw_items = [part.strip() for part in re.split(r"[\s,]+", value) if part.strip()]
    elif isinstance(value, list):
        raw_items = [str(item).strip() for item in value if str(item).strip()]
    else:
        return []
    tags: list[str] = []
    for item in raw_items:
        tag = item.lower()
        if tag not in tags:
            tags.append(tag)
    return tags


def discover_nuclei_templates(templates_dir: Path) -> NucleiTemplateCatalog:
    resolved_dir = templates_dir
    if not resolved_dir.is_dir():
        return NucleiTemplateCatalog(
            templates_dir=str(resolved_dir),
            warnings=[f"Nuclei templates directory not found: {resolved_dir}"],
        )
    paths = sorted({*resolved_dir.rglob("*.yaml"), *resolved_dir.rglob("*.yml")})
    if not paths:
        return NucleiTemplateCatalog(
            templates_dir=str(resolved_dir),
            warnings=[f"No Nuclei templates found in {resolved_dir}"],
        )
    templates: list[NucleiTemplateInfo] = []
    warnings: list[str] = []
    seen_ids: set[str] = set()
    for path in paths:
        relative_path = path.relative_to(resolved_dir).as_posix()
        try:
            parsed = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, yaml.YAMLError) as exc:
            warnings.append(f"{relative_path}: {type(exc).__name__} ignored")
            continue
        if not isinstance(parsed, dict):
            warnings.append(f"{relative_path}: template is not a YAML mapping")
            continue
        raw_id = parsed.get("id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            warnings.append(f"{relative_path}: missing template id")
            continue
        template_id = raw_id.strip()
        if template_id in seen_ids:
            warnings.append(f"{relative_path}: duplicate template id '{template_id}' ignored")
            continue
        seen_ids.add(template_id)
        info = parsed.get("info")
        if not isinstance(info, dict):
            info = {}
        raw_name = info.get("name")
        name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else template_id
        raw_severity = str(info.get("severity") or "unknown").strip().lower()
        severity = raw_severity if raw_severity in _ALLOWED_SEVERITIES else "unknown"
        raw_description = info.get("description")
        description = raw_description.strip()[:2000] if isinstance(raw_description, str) else ""
        templates.append(
            NucleiTemplateInfo(
                id=template_id,
                name=name,
                severity=severity,
                tags=_normalize_tags(info.get("tags")),
                description=description,
                path=relative_path,
            )
        )
    templates.sort(key=lambda item: item.id.lower())
    return NucleiTemplateCatalog(
        templates_dir=str(resolved_dir),
        templates=templates,
        warnings=warnings,
    )
