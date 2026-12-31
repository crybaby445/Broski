"""Authoritative vulnerability and exposure intelligence providers.

Intel records are data, not hardcoded Python rules. The local provider reads a
versioned JSON snapshot and returns only records that match observed service
product/version fingerprints (or evidence signal tokens for behavioral entries).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from broski.core.config import IntelSettings

_VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")


@dataclass(frozen=True)
class IntelRecord:
    record_id: str
    kind: str
    title: str
    description: str
    product: str
    aliases: tuple[str, ...] = ()
    affected_ranges: tuple[dict[str, str], ...] = ()
    cve_id: str | None = None
    cwe_refs: tuple[str, ...] = ()
    severity: str | None = None
    cvss_score: float | None = None
    known_exploitation: str = "unknown"
    references: tuple[dict[str, str], ...] = ()
    preconditions: tuple[dict[str, Any], ...] = ()
    validation_steps: tuple[str, ...] = ()
    exploitation_context: str = ""
    signal_tokens: tuple[str, ...] = ()
    matched_services: tuple[dict[str, Any], ...] = field(default_factory=tuple)

    def to_prompt(self) -> dict[str, Any]:
        return {
            "intel_id": self.record_id,
            "kind": self.kind,
            "cve_id": self.cve_id,
            "title": self.title,
            "description": self.description,
            "product": self.product,
            "affected_ranges": list(self.affected_ranges),
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "cwe_refs": list(self.cwe_refs),
            "known_exploitation": self.known_exploitation,
            "references": list(self.references),
            "preconditions": list(self.preconditions),
            "validation_steps": list(self.validation_steps),
            "exploitation_context": self.exploitation_context,
            "matched_services": list(self.matched_services),
        }


@dataclass(frozen=True)
class IntelQueryResult:
    status: str
    provider: str
    records: list[IntelRecord] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    snapshot_path: str | None = None

    @property
    def available(self) -> bool:
        return self.status in ("ok", "partial")

    def records_for_prompt(self) -> list[dict[str, Any]]:
        return [record.to_prompt() for record in self.records]

    def record_by_id(self) -> dict[str, IntelRecord]:
        return {record.record_id.lower(): record for record in self.records}

    def record_by_cve(self) -> dict[str, IntelRecord]:
        return {record.cve_id.upper(): record for record in self.records if record.cve_id}


class IntelProvider:
    name = "intel"

    def query(self, dossier: dict[str, Any]) -> IntelQueryResult:
        raise NotImplementedError


def _string_tuple(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value.strip(),) if value.strip() else ()
    if isinstance(value, list):
        return tuple(str(item).strip() for item in value if str(item).strip())
    return ()


def _reference_tuple(value: Any) -> tuple[dict[str, str], ...]:
    references: list[dict[str, str]] = []
    if not isinstance(value, list):
        return ()
    for item in value:
        if isinstance(item, str) and item.strip():
            references.append({"title": item.strip(), "url": ""})
        elif isinstance(item, dict):
            title = str(item.get("title") or item.get("name") or "").strip()
            url = str(item.get("url") or item.get("link") or "").strip()
            if title or url:
                references.append({"title": title or url, "url": url})
    return tuple(references)


def _dict_tuple(value: Any) -> tuple[dict[str, Any], ...]:
    if not isinstance(value, list):
        return ()
    return tuple(dict(item) for item in value if isinstance(item, dict))


def _parse_record(raw: dict[str, Any]) -> IntelRecord | None:
    cve_id = str(raw.get("cve_id") or "").strip().upper() or None
    record_id = str(raw.get("id") or raw.get("intel_id") or "").strip()
    if not record_id and cve_id:
        record_id = cve_id.lower()
    title = str(raw.get("title") or "").strip()
    if not record_id or not title:
        return None
    kind = str(raw.get("kind") or ("cve" if cve_id else "behavior")).strip().lower()
    raw_score = raw.get("cvss_score")
    cvss_score: float | None = None
    if (
        isinstance(raw_score, int | float)
        and not isinstance(raw_score, bool)
        and 0.0 <= float(raw_score) <= 10.0
    ):
        cvss_score = round(float(raw_score), 2)
    return IntelRecord(
        record_id=record_id,
        kind=kind,
        title=title,
        description=str(raw.get("description") or raw.get("summary") or "").strip(),
        product=str(raw.get("product") or "").strip(),
        aliases=_string_tuple(raw.get("aliases")),
        affected_ranges=_dict_tuple(raw.get("affected_ranges") or raw.get("versions")),
        cve_id=cve_id,
        cwe_refs=_string_tuple(raw.get("cwe_refs")),
        severity=str(raw.get("severity") or "").strip().lower() or None,
        cvss_score=cvss_score,
        known_exploitation=str(raw.get("known_exploitation") or "unknown").strip().lower(),
        references=_reference_tuple(raw.get("references")),
        preconditions=_dict_tuple(raw.get("preconditions")),
        validation_steps=_string_tuple(raw.get("validation_steps")),
        exploitation_context=str(raw.get("exploitation_context") or "").strip(),
        signal_tokens=_string_tuple(raw.get("signal_tokens")),
    )


def _version_tuple(version: str) -> tuple[int, int, int] | None:
    match = _VERSION_RE.search(version)
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3) or 0)


def _in_range(version: str, low: str, high: str) -> bool:
    version_tuple = _version_tuple(version)
    low_tuple = _version_tuple(low)
    high_tuple = _version_tuple(high)
    if version_tuple is None or low_tuple is None or high_tuple is None:
        return False
    return low_tuple <= version_tuple <= high_tuple


_GENERIC_PRODUCT_TOKENS = frozenset(
    {"http", "https", "http-proxy", "ssl/http", "web", "web server", "server", "http server"}
)


def _product_tokens(record: IntelRecord) -> list[str]:
    tokens = [record.product, *record.aliases]
    return [
        token.strip().lower()
        for token in tokens
        if token and token.strip() and token.strip().lower() not in _GENERIC_PRODUCT_TOKENS
    ]


def _service_text(service: dict[str, Any]) -> str:
    return " ".join(str(service.get(key) or "") for key in ("name", "product", "version")).lower()


def _service_matches_product(service: dict[str, Any], record: IntelRecord) -> bool:
    text = _service_text(service)
    if not text.strip():
        return False
    return any(token in text for token in _product_tokens(record))


def _dossier_text(dossier: dict[str, Any]) -> str:
    parts = [str(item) for item in dossier.get("fingerprint_texts", [])]
    for key in ("findings", "evidence", "endpoints"):
        for item in dossier.get(key, []):
            if isinstance(item, dict):
                parts.append(json.dumps(item, sort_keys=True, default=str))
    return "\n".join(parts).lower()


def _version_from_text(text: str, record: IntelRecord) -> str | None:
    for token in _product_tokens(record):
        escaped = re.escape(token)
        match = re.search(rf"{escaped}[\s/_-]*(\d+\.\d+(?:\.\d+)?)", text, re.IGNORECASE)
        if match:
            return match.group(1)
    return None


def _record_matches_service(
    record: IntelRecord, service: dict[str, Any], dossier_text: str
) -> bool:
    if not _service_matches_product(service, record):
        return False
    version = str(service.get("version") or "").strip()
    if not version:
        version = _version_from_text(dossier_text, record) or ""
    if not version:
        return not record.affected_ranges
    if not record.affected_ranges:
        return True
    return any(
        _in_range(
            version,
            str(item.get("min") or item.get("from") or ""),
            str(item.get("max") or item.get("to") or ""),
        )
        for item in record.affected_ranges
    )


def _resolve_snapshot_path(configured: str | None) -> Path | None:
    if not configured:
        return None
    path = Path(configured)
    if path.is_absolute():
        return path
    candidates = [Path.cwd() / path]
    for parent in Path(__file__).resolve().parents:
        candidates.append(parent / path)
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


class LocalIntelProvider(IntelProvider):
    name = "local_snapshot"

    def __init__(self, settings: IntelSettings | None = None) -> None:
        self.settings = settings or IntelSettings()

    def _load(self) -> tuple[list[IntelRecord], str | None, list[str]]:
        path = _resolve_snapshot_path(self.settings.snapshot_path)
        if path is None:
            return [], None, ["Intel snapshot path is not configured"]
        if not path.is_file():
            return [], str(path), [f"Intel snapshot not found: {path}"]
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return [], str(path), [f"Intel snapshot unreadable: {exc}"]
        if isinstance(payload, dict):
            raw_records = payload.get("records", [])
        elif isinstance(payload, list):
            raw_records = payload
        else:
            return [], str(path), ["Intel snapshot must be a JSON list or object"]
        if not isinstance(raw_records, list):
            return [], str(path), ["Intel snapshot records must be a list"]
        records: list[IntelRecord] = []
        for raw in raw_records:
            if not isinstance(raw, dict):
                continue
            parsed = _parse_record(raw)
            if parsed is not None:
                records.append(parsed)
        return records, str(path), []

    def query(self, dossier: dict[str, Any]) -> IntelQueryResult:
        if not self.settings.enabled:
            return IntelQueryResult(
                status="unavailable",
                provider=self.name,
                errors=["Intel provider is disabled"],
            )
        records, path, errors = self._load()
        if errors:
            return IntelQueryResult(
                status="unavailable",
                provider=self.name,
                errors=errors,
                snapshot_path=path,
            )
        services = [service for service in dossier.get("services", []) if isinstance(service, dict)]
        text = _dossier_text(dossier)
        matched: list[IntelRecord] = []
        for record in records:
            matched_services: tuple[dict[str, Any], ...] = ()
            if record.kind == "behavior":
                tokens = [token.lower() for token in record.signal_tokens if token]
                if tokens and any(token in text for token in tokens):
                    http_services = [
                        service
                        for service in services
                        if str(service.get("name") or "").lower()
                        in ("http", "https", "http-proxy", "ssl/http")
                    ]
                    matched_services = tuple(http_services[:1] or services[:1])
                else:
                    continue
            else:
                matching_services = tuple(
                    service
                    for service in services
                    if _record_matches_service(record, service, text)
                )
                if not matching_services:
                    continue
                matched_services = matching_services
            matched.append(
                IntelRecord(
                    record_id=record.record_id,
                    kind=record.kind,
                    title=record.title,
                    description=record.description,
                    product=record.product,
                    aliases=record.aliases,
                    affected_ranges=record.affected_ranges,
                    cve_id=record.cve_id,
                    cwe_refs=record.cwe_refs,
                    severity=record.severity,
                    cvss_score=record.cvss_score,
                    known_exploitation=record.known_exploitation,
                    references=record.references,
                    preconditions=record.preconditions,
                    validation_steps=record.validation_steps,
                    exploitation_context=record.exploitation_context,
                    signal_tokens=record.signal_tokens,
                    matched_services=matched_services,
                )
            )
            if len(matched) >= self.settings.max_records:
                break
        return IntelQueryResult(
            status="ok",
            provider=self.name,
            records=matched,
            snapshot_path=path,
        )


class CompositeIntelProvider(IntelProvider):
    """Combines local snapshot with optional online authoritative providers."""

    name = "composite"

    def __init__(
        self,
        providers: list[IntelProvider],
        *,
        kev_url: str | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.providers = providers
        self.kev_url = kev_url
        self.timeout_seconds = timeout_seconds

    def _kev_cves(self) -> tuple[set[str], list[str]]:
        if not self.kev_url:
            return set(), []
        try:
            import httpx

            response = httpx.get(
                self.kev_url,
                timeout=self.timeout_seconds,
                headers={"User-Agent": "broski-ai/0.1"},
            )
            response.raise_for_status()
            payload = response.json()
        except Exception as exc:
            return set(), [f"KEV request failed: {type(exc).__name__}: {exc}"]
        cves: set[str] = set()
        for item in payload.get("vulnerabilities", []) if isinstance(payload, dict) else []:
            if isinstance(item, dict) and isinstance(item.get("cveID"), str):
                cves.add(item["cveID"].upper())
        return cves, []

    def query(self, dossier: dict[str, Any]) -> IntelQueryResult:
        errors: list[str] = []
        by_key: dict[str, IntelRecord] = {}
        any_ok = False
        for provider in self.providers:
            result = provider.query(dossier)
            if result.available:
                any_ok = True
            else:
                errors.extend(result.errors or [f"{provider.name}: unavailable"])
            for record in result.records:
                key = (record.cve_id or record.record_id).upper()
                existing = by_key.get(key)
                if existing is None:
                    by_key[key] = record
                    continue
                references = list(existing.references)
                for ref in record.references:
                    if ref not in references:
                        references.append(ref)
                cwes = sorted(set(existing.cwe_refs) | set(record.cwe_refs))
                severity = existing.severity or record.severity
                score = (
                    existing.cvss_score if existing.cvss_score is not None else record.cvss_score
                )
                from dataclasses import replace

                by_key[key] = replace(
                    existing,
                    references=tuple(references),
                    cwe_refs=tuple(cwes),
                    severity=severity,
                    cvss_score=score,
                    matched_services=(existing.matched_services or record.matched_services),
                )
        kev_cves, kev_errors = self._kev_cves()
        errors.extend(kev_errors)
        if kev_cves:
            from dataclasses import replace

            for key, record in list(by_key.items()):
                if record.cve_id and record.cve_id.upper() in kev_cves:
                    by_key[key] = replace(record, known_exploitation="known_in_the_wild")
        records = sorted(
            by_key.values(),
            key=lambda item: item.cve_id or item.record_id,
        )
        if not any_ok:
            return IntelQueryResult(status="unavailable", provider=self.name, errors=errors)
        return IntelQueryResult(
            status="partial" if errors else "ok",
            provider=self.name,
            records=records,
            errors=errors,
        )


def build_intel_provider(settings: IntelSettings) -> IntelProvider:
    local = LocalIntelProvider(settings)
    if settings.web_research_url:
        from broski.domain.intel_online import WebResearchClientProvider

        return CompositeIntelProvider(
            [local, WebResearchClientProvider(settings)],
            kev_url=None,
            timeout_seconds=settings.online_timeout_seconds,
        )
    if not settings.online_enabled:
        return local
    from broski.domain.intel_online import NvdIntelProvider, OsvIntelProvider

    return CompositeIntelProvider(
        [local, NvdIntelProvider(settings), OsvIntelProvider(settings)],
        kev_url=settings.kev_url,
        timeout_seconds=settings.online_timeout_seconds,
    )
