"""Shared adapter helpers for policy-checked HTTP fetching with redirects."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin

from broski.tools.base import ToolContext, ToolExecutionError
from broski.tools.http_client import (
    FetchedResponse,
    HttpTarget,
    fetch_pinned,
    https_variant,
    parse_http_target,
    response_requires_https,
)

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


@dataclass
class HttpFetchOutcome:
    response: FetchedResponse | None
    redirects: list[str]
    blocked_redirect: dict[str, Any] | None
    error: str | None = None
    final_target: HttpTarget | None = None
    scheme_switched: bool = False


@dataclass(frozen=True)
class CatchAllBaseline:
    status_code: int | None = None
    content_length: int | None = None
    content_hash: str | None = None


def response_body_hash(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def baseline_signature(context: ToolContext, target: HttpTarget) -> CatchAllBaseline:
    if not context.resolved_ips:
        return CatchAllBaseline()
    try:
        response = fetch_pinned(
            target,
            resolved_ip=context.resolved_ips[0],
            timeout=min(context.settings.http_timeout_seconds, 5.0),
            max_body_bytes=min(context.settings.max_http_body_bytes, 65536),
        )
    except ToolExecutionError:
        return CatchAllBaseline()
    return CatchAllBaseline(
        status_code=response.status_code,
        content_length=len(response.body),
        content_hash=response_body_hash(response.body),
    )


def is_catch_all_match(
    *,
    status_code: int | None,
    length: int | None,
    baseline: CatchAllBaseline,
    body_hash: str | None = None,
) -> bool:
    if baseline.status_code is None or status_code is None:
        return False
    if status_code != baseline.status_code:
        return False
    if body_hash is not None and baseline.content_hash is not None:
        return body_hash == baseline.content_hash
    return (
        length is not None
        and baseline.content_length is not None
        and length == baseline.content_length
    )


def detect_https_target(context: ToolContext, target: HttpTarget) -> HttpTarget:
    if target.scheme != "http" or not context.resolved_ips:
        return target
    try:
        response = fetch_pinned(
            target,
            resolved_ip=context.resolved_ips[0],
            timeout=min(context.settings.http_timeout_seconds, 2.0),
            max_body_bytes=min(context.settings.max_http_body_bytes, 8192),
        )
    except ToolExecutionError:
        return target
    if response_requires_https(
        response.status_code, response.headers, response.body
    ):
        return https_variant(target)
    return target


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
    scheme_switched = False

    while True:
        response = fetch_pinned(
            current,
            resolved_ip=resolved_ip,
            timeout=context.settings.http_timeout_seconds,
            max_body_bytes=context.settings.max_http_body_bytes,
            method=method,
        )
        if current.scheme == "http" and response_requires_https(
            response.status_code, response.headers, response.body
        ):
            https_target = https_variant(current)
            try:
                https_response = fetch_pinned(
                    https_target,
                    resolved_ip=resolved_ip,
                    timeout=context.settings.http_timeout_seconds,
                    max_body_bytes=context.settings.max_http_body_bytes,
                    method=method,
                )
            except ToolExecutionError:
                pass
            else:
                current = https_target
                response = https_response
                scheme_switched = True
        location = response.headers.get("location")
        if (
            not follow_redirects
            or response.status_code not in REDIRECT_STATUSES
            or not location
        ):
            return HttpFetchOutcome(
                response=response,
                redirects=redirects,
                blocked_redirect=None,
                final_target=current,
                scheme_switched=scheme_switched,
            )

        if len(redirects) >= max_redirects:
            return HttpFetchOutcome(
                response=response,
                redirects=redirects,
                blocked_redirect=None,
                error=f"Maximum redirect count ({max_redirects}) reached",
                final_target=current,
                scheme_switched=scheme_switched,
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
                final_target=current,
                scheme_switched=scheme_switched,
            )
        if not decision.resolved_ips:
            raise ToolExecutionError("Redirect policy allowed but returned no resolved IP")
        redirects.append(redirect_url)
        current = parse_http_target(redirect_url)
        resolved_ip = decision.resolved_ips[0]
