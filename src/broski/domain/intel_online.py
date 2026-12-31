"""Online authoritative intel providers (NVD, OSV, CISA KEV)."""

from __future__ import annotations

import os
import re
from typing import Any

import httpx

from broski.core.config import IntelSettings
from broski.domain.intel import (
    IntelProvider,
    IntelQueryResult,
    IntelRecord,
    _string_tuple,
)

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)


def _services(dossier: dict[str, Any]) -> list[dict[str, Any]]:
    return [s for s in dossier.get("services", []) if isinstance(s, dict)]


def _product_name(service: dict[str, Any]) -> str:
    product = str(service.get("product") or service.get("name") or "").strip()
    return re.sub(r"[/_-]?\d+(?:\.\d+)+$", "", product).strip() or product


def _version(service: dict[str, Any]) -> str:
    version = str(service.get("version") or "").strip()
    if version:
        return version
    product = str(service.get("product") or "")
    match = re.search(r"(\d+\.\d+(?:\.\d+)*)", product)
    return match.group(1) if match else ""


def _token_match(observed: str, cpe_product: str, cpe_vendor: str) -> bool:
    obs = observed.lower()
    prod = cpe_product.lower()
    vendor = cpe_vendor.lower()
    aliases = {"miniserv": "webmin", "apache tomcat": "tomcat"}
    for key, value in aliases.items():
        if key in obs:
            obs = obs.replace(key, value)
    return bool(prod in obs or obs in prod or (vendor and vendor in obs and prod[:4] in obs))


def _version_in_ranges(version: str, ranges: list[dict[str, str]]) -> bool:
    if not version or not ranges:
        return False
    from broski.domain.intel import _in_range

    return any(
        _in_range(version, r.get("min", ""), r.get("max", ""))
        for r in ranges
        if r.get("min") and r.get("max")
    )


def _nvd_ranges(cve: dict[str, Any], observed_product: str) -> list[dict[str, str]]:
    ranges: list[dict[str, str]] = []
    configs = cve.get("configurations")
    if not isinstance(configs, list):
        return ranges
    for config in configs:
        if not isinstance(config, dict):
            continue
        for node in config.get("nodes", []) or []:
            if not isinstance(node, dict):
                continue
            for match in node.get("cpeMatch", []) or []:
                if not isinstance(match, dict) or not match.get("vulnerable"):
                    continue
                criteria = str(match.get("criteria") or "")
                parts = criteria.split(":")
                if len(parts) < 6 or parts[1] != "2.3":
                    continue
                vendor, product, version = parts[3], parts[4], parts[5]
                if not _token_match(observed_product, product, vendor):
                    continue
                low = (
                    match.get("versionStartIncluding")
                    or match.get("versionStartExcluding")
                    or (version if version not in ("*", "-") else "")
                )
                high = (
                    match.get("versionEndIncluding")
                    or match.get("versionEndExcluding")
                    or (version if version not in ("*", "-") else "")
                )
                if low and high:
                    ranges.append({"min": str(low), "max": str(high)})
    return ranges


def _nvd_record(raw: dict[str, Any], service: dict[str, Any]) -> IntelRecord | None:
    cve = raw.get("cve") if isinstance(raw, dict) else None
    if not isinstance(cve, dict):
        return None
    cve_id = str(cve.get("id") or "").upper()
    if not _CVE_RE.fullmatch(cve_id):
        return None
    observed_product = _product_name(service)
    version = _version(service)
    ranges = _nvd_ranges(cve, observed_product)
    descriptions = cve.get("descriptions") or []
    description = next(
        (
            str(d.get("value") or "")
            for d in descriptions
            if isinstance(d, dict) and d.get("lang") == "en"
        ),
        "",
    )
    if ranges:
        if version and not _version_in_ranges(version, ranges):
            return None
    elif not (version and version in description):
        return None
    cwes: list[str] = []
    weaknesses = cve.get("weaknesses") or []
    for item in weaknesses:
        if not isinstance(item, dict):
            continue
        for desc in item.get("description", []) or []:
            if isinstance(desc, dict):
                value = str(desc.get("value") or "")
                if value.startswith("CWE-"):
                    cwes.append(value)
    refs = tuple(
        {"title": str(r.get("source") or r.get("url") or ""), "url": str(r.get("url") or "")}
        for r in (cve.get("references") or [])
        if isinstance(r, dict) and str(r.get("url") or "").startswith("http")
    )
    severity = None
    score = None
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) if isinstance(metrics, dict) else None
        if isinstance(entries, list) and entries:
            data = entries[0].get("cvssData") if isinstance(entries[0], dict) else None
            if isinstance(data, dict):
                raw_score = data.get("baseScore")
                if isinstance(raw_score, int | float):
                    score = round(float(raw_score), 2)
                raw_sev = data.get("baseSeverity") or entries[0].get("baseSeverity")
                if isinstance(raw_sev, str):
                    severity = raw_sev.lower()
            break
    return IntelRecord(
        record_id=cve_id.lower(),
        kind="cve",
        title=description[:300] or cve_id,
        description=description,
        product=observed_product,
        affected_ranges=tuple(ranges),
        cve_id=cve_id,
        cwe_refs=_string_tuple(cwes),
        severity=severity,
        cvss_score=score,
        known_exploitation="unknown",
        references=refs,
        exploitation_context=(
            "Submitted for grounded research review; no exploit actions are derived automatically."
        ),
        matched_services=(service,),
    )


class NvdIntelProvider(IntelProvider):
    name = "nvd"

    def __init__(self, settings: IntelSettings, *, client: httpx.Client | None = None) -> None:
        self.settings = settings
        self.client = client

    def query(self, dossier: dict[str, Any]) -> IntelQueryResult:
        records: list[IntelRecord] = []
        errors: list[str] = []
        seen: set[str] = set()
        headers = {"User-Agent": "broski-ai/0.1"}
        api_key = os.environ.get(self.settings.nvd_api_key_env or "")
        if api_key:
            headers["apiKey"] = api_key
        for service in _services(dossier)[:5]:
            product = _product_name(service)
            if not product:
                continue
            params: dict[str, str | int] = {
                "keywordSearch": product,
                "resultsPerPage": 20,
            }
            try:
                if self.client is not None:
                    response = self.client.get(
                        self.settings.nvd_url,
                        params=params,
                        headers=headers,
                        timeout=self.settings.online_timeout_seconds,
                    )
                else:
                    response = httpx.get(
                        self.settings.nvd_url,
                        params=params,
                        headers=headers,
                        timeout=self.settings.online_timeout_seconds,
                    )
                response.raise_for_status()
                payload = response.json()
            except Exception as exc:
                errors.append(f"NVD request failed for {product}: {type(exc).__name__}: {exc}")
                continue
            for item in payload.get("vulnerabilities", []) if isinstance(payload, dict) else []:
                record = _nvd_record(item, service)
                if record is not None and record.record_id not in seen:
                    seen.add(record.record_id)
                    records.append(record)
        if errors and not records:
            return IntelQueryResult(status="unavailable", provider=self.name, errors=errors)
        status = "partial" if errors else "ok"
        return IntelQueryResult(
            status=status,
            provider=self.name,
            records=records[: self.settings.max_records],
            errors=errors,
        )


class OsvIntelProvider(IntelProvider):
    name = "osv"

    def __init__(self, settings: IntelSettings, *, client: httpx.Client | None = None) -> None:
        self.settings = settings
        self.client = client

    def query(self, dossier: dict[str, Any]) -> IntelQueryResult:
        records: list[IntelRecord] = []
        errors: list[str] = []
        for service in _services(dossier)[:5]:
            product = _product_name(service)
            version = _version(service)
            if not product:
                continue
            payload: dict[str, Any] = {"package": {"name": product}}
            if version:
                payload["version"] = version
            try:
                if self.client is not None:
                    response = self.client.post(
                        self.settings.osv_url,
                        json=payload,
                        timeout=self.settings.online_timeout_seconds,
                    )
                else:
                    response = httpx.post(
                        self.settings.osv_url,
                        json=payload,
                        timeout=self.settings.online_timeout_seconds,
                    )
                response.raise_for_status()
                data = response.json()
            except Exception as exc:
                errors.append(f"OSV request failed for {product}: {type(exc).__name__}: {exc}")
                continue
            for item in data.get("vulns", []) if isinstance(data, dict) else []:
                if not isinstance(item, dict):
                    continue
                aliases = [str(a).upper() for a in item.get("aliases", []) if isinstance(a, str)]
                cve_ids = [
                    a
                    for a in [item.get("id"), *aliases]
                    if isinstance(a, str) and _CVE_RE.fullmatch(a)
                ]
                cve_id = cve_ids[0] if cve_ids else None
                if not cve_id:
                    continue
                refs = tuple(
                    {"title": str(r.get("type") or cve_id), "url": str(r.get("url") or "")}
                    for r in item.get("references", [])
                    if isinstance(r, dict) and str(r.get("url") or "").startswith("http")
                )
                records.append(
                    IntelRecord(
                        record_id=f"osv-{cve_id.lower()}",
                        kind="cve",
                        title=str(item.get("summary") or cve_id),
                        description=str(item.get("details") or item.get("summary") or ""),
                        product=product,
                        cve_id=cve_id,
                        references=refs,
                        exploitation_context=(
                            "Submitted for grounded research review; no exploit actions "
                            "are derived automatically."
                        ),
                        matched_services=(service,),
                    )
                )
        if errors and not records:
            return IntelQueryResult(status="unavailable", provider=self.name, errors=errors)
        return IntelQueryResult(
            status="partial" if errors else "ok",
            provider=self.name,
            records=records[: self.settings.max_records],
            errors=errors,
        )


class WebResearchClientProvider(IntelProvider):
    """Control-plane client for the isolated web-research service."""

    name = "web_research"

    def __init__(self, settings: IntelSettings, *, client: httpx.Client | None = None) -> None:
        self.settings = settings
        self.client = client

    def query(self, dossier: dict[str, Any]) -> IntelQueryResult:
        url = (self.settings.web_research_url or "").rstrip("/")
        if not url:
            return IntelQueryResult(
                status="unavailable",
                provider=self.name,
                errors=["web_research_url is not configured"],
            )
        local_services = {
            str(service.get("id")): service
            for service in _services(dossier)
            if service.get("id") is not None
        }
        payload = {
            "services": [
                {
                    "id": service.get("id"),
                    "name": service.get("name"),
                    "product": service.get("product"),
                    "version": service.get("version"),
                    "port": service.get("port"),
                    "protocol": service.get("protocol"),
                }
                for service in _services(dossier)[:20]
            ],
            "fingerprint_texts": [
                str(text)[:500] for text in dossier.get("fingerprint_texts", [])[:20]
            ],
        }
        headers = {"Content-Type": "application/json"}
        token = os.environ.get(self.settings.web_research_token_env or "")
        if token:
            headers["X-Web-Research-Token"] = token
        try:
            if self.client is not None:
                response = self.client.post(
                    f"{url}/lookup",
                    json=payload,
                    headers=headers,
                    timeout=self.settings.online_timeout_seconds,
                )
            else:
                response = httpx.post(
                    f"{url}/lookup",
                    json=payload,
                    headers=headers,
                    timeout=self.settings.online_timeout_seconds,
                )
            response.raise_for_status()
            body = response.json()
        except Exception as exc:
            return IntelQueryResult(
                status="unavailable",
                provider=self.name,
                errors=[f"web-research request failed: {type(exc).__name__}: {exc}"],
            )
        records: list[IntelRecord] = []
        errors = [str(item) for item in body.get("errors", [])] if isinstance(body, dict) else []
        for raw in body.get("records", []) if isinstance(body, dict) else []:
            if not isinstance(raw, dict):
                continue
            matched = []
            for service in raw.get("matched_services", []) or []:
                service_id = str(service.get("id")) if isinstance(service, dict) else ""
                matched.append(local_services.get(service_id, service))
            records.append(
                IntelRecord(
                    record_id=str(raw.get("intel_id") or raw.get("cve_id") or "").lower(),
                    kind=str(raw.get("kind") or "cve"),
                    title=str(raw.get("title") or ""),
                    description=str(raw.get("description") or ""),
                    product=str(raw.get("product") or ""),
                    affected_ranges=tuple(
                        dict(item)
                        for item in raw.get("affected_ranges", [])
                        if isinstance(item, dict)
                    ),
                    cve_id=str(raw.get("cve_id") or "").upper() or None,
                    cwe_refs=tuple(str(item) for item in raw.get("cwe_refs", [])),
                    severity=raw.get("severity"),
                    cvss_score=raw.get("cvss_score"),
                    known_exploitation=str(raw.get("known_exploitation") or "unknown"),
                    references=tuple(
                        dict(item) for item in raw.get("references", []) if isinstance(item, dict)
                    ),
                    preconditions=tuple(
                        dict(item)
                        for item in raw.get("preconditions", [])
                        if isinstance(item, dict)
                    ),
                    validation_steps=tuple(str(item) for item in raw.get("validation_steps", [])),
                    exploitation_context=str(raw.get("exploitation_context") or ""),
                    matched_services=tuple(matched),
                )
            )
        status = str(body.get("status") or "ok") if isinstance(body, dict) else "unavailable"
        return IntelQueryResult(
            status=status if status in ("ok", "partial", "unavailable") else "partial",
            provider=self.name,
            records=records,
            errors=errors,
        )
