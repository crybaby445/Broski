"""Nuclei adapter: approval-gated, pinned allowlisted templates only, JSONL parsing."""

from __future__ import annotations

import re
from typing import Any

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
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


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

    def execute(self, context: ToolContext) -> ToolResult:
        target = target_http_target(context)
        target_url = target.display_url
        templates_dir = resolve_repo_path(context.settings.nuclei_templates_dir)
        if not templates_dir.is_dir():
            raise ToolExecutionError(
                f"Nuclei template allowlist directory not found: {templates_dir}"
            )
        templates = sorted(
            [*templates_dir.glob("*.yaml"), *templates_dir.glob("*.yml")]
        )
        if not templates:
            raise ToolExecutionError(
                f"No allowlisted Nuclei templates found in {templates_dir}"
            )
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
            "-t",
            str(templates_dir),
            "-rate-limit",
            str(rate),
            "-concurrency",
            str(concurrency),
        ]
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
            severity = severity_raw if severity_raw in _ALLOWED_SEVERITIES else "info"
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
                "severity": severity,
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
                    "severity": severity,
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
                    severity=severity,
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
            "templates": [path.name for path in templates],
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
