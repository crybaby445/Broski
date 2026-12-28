"""Nuclei adapter: approval-gated, pinned allowlisted templates only, JSONL parsing."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from broski.core.errors import ValidationError
from broski.domain.nuclei_templates import read_template_id
from broski.tools.adapters.external import (
    check_external_tool_version,
    effective_limit,
    normalize_url_host_port,
    parse_jsonl_output,
    resolve_repo_path,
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

_ALLOWED_SEVERITIES = {"info", "low", "medium", "high", "critical"}
_SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")
_PARAMETER_KEYS = {"templates", "tags", "severity"}
_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_TEMPLATE_SELECTOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


def _normalize_string_list(
    value: Any,
    field: str,
    *,
    lowercase: bool = False,
) -> list[str]:
    if isinstance(value, str):
        raw_items = [part.strip() for part in re.split(r"[\s,]+", value) if part.strip()]
    elif isinstance(value, list) and all(isinstance(item, str) for item in value):
        raw_items = [item.strip() for item in value if item.strip()]
    else:
        raise ValidationError(
            f"{field} must be a non-empty list of strings or comma-separated string",
            code="invalid_parameters",
        )
    if not raw_items:
        raise ValidationError(
            f"{field} must be a non-empty list of strings or comma-separated string",
            code="invalid_parameters",
        )
    normalized: list[str] = []
    for item in raw_items:
        candidate = item.lower() if lowercase else item
        if candidate not in normalized:
            normalized.append(candidate)
    return normalized


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    text = str(value).strip()
    return [part.strip() for part in re.split(r"[,;\s]+", text) if part.strip()]


def _normalize_cves(value: Any) -> list[str]:
    text = " ".join(_as_list(value))
    return sorted({match.group(0).upper() for match in _CVE_RE.finditer(text)})


def _normalize_cwes(value: Any) -> list[str]:
    matches: list[str] = []
    for item in _as_list(value):
        for match in _CWE_RE.finditer(item):
            normalized = match.group(0).upper()
            if normalized not in matches:
                matches.append(normalized)
        if not _CWE_RE.search(item) and item.isdigit():
            normalized = f"CWE-{item}"
            if normalized not in matches:
                matches.append(normalized)
    return matches


def _parse_cvss(value: Any) -> float | None:
    if value is None:
        return None
    try:
        parsed = float(str(value).strip())
    except ValueError:
        return None
    if not 0.0 <= parsed <= 10.0:
        return None
    return round(parsed, 2)


class NucleiAdapter(ToolAdapter):
    method = "nuclei"

    def validate_parameters(self, parameters: dict[str, Any]) -> dict[str, Any]:
        unknown = set(parameters) - _PARAMETER_KEYS
        if unknown:
            raise ValidationError(
                f"Unknown nuclei parameters: {sorted(unknown)}",
                code="invalid_parameters",
            )
        normalized: dict[str, Any] = {}
        if parameters.get("templates") is not None:
            templates = _normalize_string_list(parameters["templates"], "templates")
            invalid_templates = [
                template_id
                for template_id in templates
                if not _TEMPLATE_SELECTOR_RE.fullmatch(template_id)
            ]
            if invalid_templates:
                raise ValidationError(
                    "templates must be template ids, not paths: "
                    f"{invalid_templates}",
                    code="invalid_parameters",
                )
            normalized["templates"] = templates
        if parameters.get("tags") is not None:
            tags = _normalize_string_list(
                parameters["tags"], "tags", lowercase=True
            )
            invalid_tags = [tag for tag in tags if not _TAG_RE.fullmatch(tag)]
            if invalid_tags:
                raise ValidationError(
                    f"Invalid nuclei tags: {invalid_tags}",
                    code="invalid_parameters",
                )
            normalized["tags"] = tags
        if parameters.get("severity") is not None:
            severities = _normalize_string_list(
                parameters["severity"], "severity", lowercase=True
            )
            invalid_severities = [
                severity for severity in severities if severity not in _ALLOWED_SEVERITIES
            ]
            if invalid_severities:
                raise ValidationError(
                    f"severity must be one of {list(_SEVERITY_ORDER)}",
                    code="invalid_parameters",
                )
            normalized["severity"] = [
                severity for severity in _SEVERITY_ORDER if severity in severities
            ]
        return normalized

    def execute(self, context: ToolContext) -> ToolResult:
        target = target_http_target(context)
        target_url = target.display_url
        templates_dir = resolve_repo_path(context.settings.nuclei_templates_dir)
        if not templates_dir.is_dir():
            raise ToolExecutionError(
                f"Nuclei templates directory not found: {templates_dir}"
            )
        templates = sorted(
            [*templates_dir.rglob("*.yaml"), *templates_dir.rglob("*.yml")]
        )
        if not templates:
            raise ToolExecutionError(
                f"No Nuclei templates found in {templates_dir}"
            )
        requested_templates: list[str] = list(
            context.parameters.get("templates") or []
        )
        tags: list[str] = list(context.parameters.get("tags") or [])
        severity: list[str] = list(context.parameters.get("severity") or [])
        selected_paths: list[Path] | None = None
        if requested_templates:
            by_id: dict[str, Path] = {}
            for path in templates:
                template_id = read_template_id(path)
                if template_id and template_id not in by_id:
                    by_id[template_id] = path
            missing = [
                template_id
                for template_id in requested_templates
                if template_id not in by_id
            ]
            if missing:
                raise ToolExecutionError(
                    "Unknown Nuclei template id(s): " + ", ".join(missing)
                )
            selected_paths = [by_id[template_id] for template_id in requested_templates]
        version_line = check_external_tool_version(
            context,
            binary=context.settings.nuclei_path,
            label="nuclei",
            expected_version=context.settings.nuclei_expected_version,
        )
        rate = effective_limit(
            context.settings.nuclei_rate_limit,
            context.limits.get("max_rate_per_second"),
        )
        concurrency = effective_limit(
            context.settings.nuclei_concurrency,
            context.limits.get("max_concurrency"),
        )
        argv = [
            context.settings.nuclei_path,
            "-u",
            target_url,
            "-jsonl",
            "-silent",
            "-no-color",
            "-no-interactsh",
            "-duc",
        ]
        if selected_paths is None:
            argv.extend(["-t", str(templates_dir)])
        else:
            for path in selected_paths:
                argv.extend(["-t", str(path)])
        if tags:
            argv.extend(["-tags", ",".join(tags)])
        if severity:
            argv.extend(["-severity", ",".join(severity)])
        argv.extend(
            [
                "-rate-limit",
                str(rate),
                "-concurrency",
                str(concurrency),
            ]
        )
        result = run_command(
            argv,
            cwd=context.workspace,
            timeout_seconds=context.settings.command_timeout_seconds,
            max_output_bytes=context.settings.max_output_bytes,
        )
        stderr_preview = result.stderr.decode("utf-8", errors="replace")[:500]
        if result.timed_out:
            raise ToolExecutionError("nuclei timed out")
        if result.returncode != 0:
            raise ToolExecutionError(
                f"nuclei exited with code {result.returncode}: {stderr_preview}"
            )
        entries, warnings = parse_jsonl_output(result.stdout)
        if result.output_truncated:
            warnings.append("output truncated at max_output_bytes")

        expected_host = context.host.lower()
        results: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        findings: list[FindingObservation] = []
        seen_keys: set[tuple[str, str]] = set()
        for entry in entries:
            info = entry.get("info")
            if not isinstance(info, dict):
                info = {}
            template_id = (
                entry.get("template-id")
                or entry.get("template_id")
                or entry.get("templateID")
                or entry.get("id")
                or "unknown-template"
            )
            template_id = str(template_id)
            name = info.get("name")
            title = str(name) if isinstance(name, str) and name.strip() else template_id
            matched_at = (
                entry.get("matched-at")
                or entry.get("matched_at")
                or entry.get("host")
                or entry.get("url")
                or target_url
            )
            matched_at = str(matched_at)
            host, endpoint_port = normalize_url_host_port(matched_at)
            if host != expected_host or (
                endpoint_port is not None and endpoint_port != target.port
            ):
                skipped.append(
                    {
                        "template_id": template_id,
                        "matched_at": matched_at,
                        "reason": "out_of_scope_host_or_port",
                    }
                )
                continue
            dedupe_key = (template_id, matched_at)
            if dedupe_key in seen_keys:
                continue
            seen_keys.add(dedupe_key)

            severity_raw = str(info.get("severity") or entry.get("severity") or "info").lower()
            finding_severity = severity_raw if severity_raw in _ALLOWED_SEVERITIES else "info"
            classification = info.get("classification")
            if not isinstance(classification, dict):
                classification = {}
            cve_refs = _normalize_cves(
                classification.get("cve-id")
                or classification.get("cve_id")
                or info.get("cve-id")
                or entry.get("cve-id")
            )
            cwe_refs = _normalize_cwes(
                classification.get("cwe-id")
                or classification.get("cwe_id")
                or info.get("cwe-id")
                or entry.get("cwe-id")
            )
            cvss_score = _parse_cvss(
                classification.get("cvss-score")
                or classification.get("cvss_score")
                or info.get("cvss-score")
                or entry.get("cvss-score")
            )
            description = info.get("description")
            if not isinstance(description, str) or not description.strip():
                description = f"Nuclei template {template_id} matched at {matched_at}"
            matcher_name = entry.get("matcher-name") or entry.get("matcher_name")
            extracted = entry.get("extracted-results") or entry.get("extracted_results")
            details = {
                "template_id": template_id,
                "template_name": title,
                "severity": finding_severity,
                "matched_at": matched_at,
                "type": entry.get("type"),
                "matcher_name": matcher_name,
                "extracted_results": extracted if isinstance(extracted, list) else [],
                "classification": classification,
                "tags": info.get("tags"),
            }
            results.append(
                {
                    "template_id": template_id,
                    "name": title,
                    "severity": finding_severity,
                    "matched_at": matched_at,
                    "type": entry.get("type"),
                    "matcher_name": matcher_name,
                    "extracted_results": details["extracted_results"],
                }
            )
            findings.append(
                FindingObservation(
                    title=title[:500],
                    description=description[:10000],
                    severity=finding_severity,
                    cwe=cwe_refs[0] if cwe_refs else None,
                    cve_refs=cve_refs,
                    cvss_score=cvss_score,
                    asset_identifier=context.host,
                    port=target.port,
                    protocol="tcp",
                    service=None,
                    details=details,
                )
            )

        summary = {
            "target_url": target_url,
            "templates_dir": str(templates_dir),
            "template_count": len(templates),
            "selected_templates": (
                [path.relative_to(templates_dir).as_posix() for path in selected_paths]
                if selected_paths is not None
                else []
            ),
            "filters": {
                "templates": requested_templates,
                "tags": tags,
                "severity": severity,
            },
            "tool_version": version_line,
            "rate_limit": rate,
            "concurrency": concurrency,
            "results": results,
            "findings_count": len(findings),
            "skipped_out_of_scope": skipped,
            "jsonl_entries": len(entries),
            "warnings": warnings,
            "output_truncated": result.output_truncated,
            "stderr_preview": stderr_preview,
            "command": result.argv,
        }
        scheme_name = "https" if target.scheme == "https" else "http"
        return ToolResult(
            summary=summary,
            raw_output=result.stdout,
            raw_filename="nuclei.jsonl",
            evidence_kind="nuclei_jsonl",
            assets=[target_asset_observation(context)],
            services=[
                ServiceObservation(
                    port=target.port,
                    protocol="tcp",
                    name=scheme_name,
                    details={
                        "scanner": "nuclei",
                        "detections": len(findings),
                    },
                )
            ],
            findings=findings,
        )
