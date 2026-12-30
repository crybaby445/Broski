"""Built-in same-origin HTML link crawler fallback for missing Katana."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

from broski.tools.adapters.common import detect_https_target, fetch_with_redirects
from broski.tools.adapters.fingerprint import (
    derive_product_version,
    extract_links,
    extract_title,
)
from broski.tools.base import (
    ServiceObservation,
    ToolAdapter,
    ToolContext,
    ToolExecutionError,
    ToolResult,
    target_asset_observation,
)
from broski.tools.http_client import HttpTarget, parse_http_target

_LINK_RE = re.compile(r"""(?:href|action|src)\s*=\s*["']([^"'#]+)""", re.I)


class HttpCrawlAdapter(ToolAdapter):
    method = "http_crawl"

    def execute(self, context: ToolContext) -> ToolResult:
        start = detect_https_target(
            context, parse_http_target(context.target, context.port)
        )
        max_pages = min(8, max(2, int(context.limits.get("max_pages", 8) or 8)))
        queue: list[tuple[str, int]] = [(start.path or "/", 0)]
        seen: set[str] = set()
        results: list[dict[str, Any]] = []
        warnings: list[str] = []
        root_product: str | None = None
        root_version: str | None = None
        while queue and len(results) < max_pages:
            path, depth = queue.pop(0)
            if path in seen:
                continue
            seen.add(path)
            probe = HttpTarget(
                scheme=start.scheme,
                host=start.host,
                port=start.port,
                path=path,
            )
            try:
                outcome = fetch_with_redirects(
                    context, probe, follow_redirects=True
                )
            except ToolExecutionError as exc:
                warnings.append(f"{probe.display_url}: {exc}")
                continue
            response = outcome.response
            if response is None:
                warnings.append(f"{probe.display_url}: {outcome.error or 'no response'}")
                continue
            body_text = response.body.decode("utf-8", errors="replace")
            title = extract_title(body_text)
            content_type = response.headers.get("content-type")
            technologies: list[str] = []
            product, version = derive_product_version(
                response.headers.get("server"), title, body_text[:4000]
            )
            if root_product is None and product:
                root_product, root_version = product, version
            results.append(
                {
                    "url": response.url,
                    "target_url": response.url,
                    "path": urlsplit(response.url).path or "/",
                    "status_code": response.status_code,
                    "title": title,
                    "content_type": content_type,
                    "technology": technologies,
                }
            )
            if depth >= 1 or "html" not in (content_type or "").lower():
                continue
            for link in extract_links(response.url, body_text, limit=30):
                link_url = link["url"]
                parts = urlsplit(link_url)
                if parts.hostname is None or parts.hostname.lower() != start.host.lower():
                    continue
                link_port = parts.port or (443 if parts.scheme == "https" else 80)
                if link_port != start.port:
                    continue
                if any(parts.path == item.get("path") for item in results):
                    continue
                if parts.path in seen:
                    continue
                decision = context.policy_engine.evaluate_target(
                    context.project,
                    target=link_url,
                    method="http_get",
                    port=start.port,
                    protocol="tcp",
                )
                if not decision.allowed:
                    warnings.append(
                        f"Skipped out-of-scope link {link_url}: {decision.code}"
                    )
                    continue
                queue.append((parts.path or "/", depth + 1))
        if not results:
            raise ToolExecutionError(
                f"HTTP crawl could not fetch any in-scope page from {start.display_url}: "
                + "; ".join(warnings[:3])
            )
        summary = {
            "target_url": start.display_url,
            "results": results,
            "result_count": len(results),
            "warnings": warnings,
            "crawler": "http_crawl",
            "max_pages": max_pages,
            "product": root_product,
            "version": root_version,
        }
        raw = json.dumps(summary, indent=2, sort_keys=True).encode("utf-8")
        scheme_name = "https" if start.scheme == "https" else "http"
        return ToolResult(
            summary=summary,
            raw_output=raw,
            raw_filename="http_crawl.json",
            evidence_kind="http_crawl",
            assets=[target_asset_observation(context)],
            services=[
                ServiceObservation(
                    port=start.port,
                    protocol="tcp",
                    name=scheme_name,
                    product=root_product,
                    version=root_version,
                    details={
                        "crawler": "http_crawl",
                        "result_count": len(results),
                    },
                )
            ],
        )
