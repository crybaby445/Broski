"""Shared adapter helpers for policy-checked HTTP fetching with redirects."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin

from broski.tools.base import ToolContext, ToolExecutionError
from broski.tools.http_client import FetchedResponse, HttpTarget, fetch_pinned, parse_http_target

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


@dataclass
class HttpFetchOutcome:
    response: FetchedResponse | None
    redirects: list[str]
    blocked_redirect: dict[str, Any] | None
    error: str | None = None


def fetch_with_redirects(
    context: ToolContext,
    target: HttpTarget,
    *,
    follow_redirects: bool,
    method: str = "GET",
) -> HttpFetchOutcome:
    if not context.resolved_ips:
        raise ToolExecutionError("No policy-resolved IP address available for request")
    current = target
    resolved_ip = context.resolved_ips[0]
    redirects: list[str] = []
    max_redirects = context.settings.max_redirects

    while True:
        response = fetch_pinned(
            current,
            resolved_ip=resolved_ip,
            timeout=context.settings.http_timeout_seconds,
            max_body_bytes=context.settings.max_http_body_bytes,
            method=method,
        )
        location = response.headers.get("location")
        if (
            not follow_redirects
            or response.status_code not in REDIRECT_STATUSES
            or not location
        ):
            return HttpFetchOutcome(response=response, redirects=redirects, blocked_redirect=None)

        if len(redirects) >= max_redirects:
            return HttpFetchOutcome(
                response=response,
                redirects=redirects,
                blocked_redirect=None,
                error=f"Maximum redirect count ({max_redirects}) reached",
            )

        redirect_url = urljoin(response.url, location)
        decision = context.policy_engine.check_redirect(
            context.project,
            source_target=response.url,
            redirect_url=redirect_url,
            method=context.method,
            protocol=context.protocol,
        )
        if not decision.allowed:
            return HttpFetchOutcome(
                response=response,
                redirects=redirects,
                blocked_redirect={
                    "url": redirect_url,
                    "code": decision.code,
                    "reason": decision.reason,
                },
            )
        if not decision.resolved_ips:
            raise ToolExecutionError("Redirect policy allowed but returned no resolved IP")
        redirects.append(redirect_url)
        current = parse_http_target(redirect_url)
        resolved_ip = decision.resolved_ips[0]
