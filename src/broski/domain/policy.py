"""Deterministic scope/authorization policy engine.

This module deliberately contains no LLM or agent logic: every allow/deny decision is
computed from structured project data, the tool catalog, and the scope resolver.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import IntEnum

from pydantic import BaseModel, Field

from broski.db.models import AssessmentProject, ScopeRule
from broski.domain.assessments import effective_project
from broski.domain.recon_approval import DEFAULT_RECON_APPROVAL_POLICY
from broski.domain.scope import (
    DNSResolver,
    ScopeError,
    TargetPattern,
    default_dns_resolver,
    extract_host_port,
    is_explicit_special_pattern,
    is_metadata_ip,
    is_special_ip,
    matches_allow,
    matches_exclude,
    parse_pattern,
    resolve_target,
)


class RiskTier(IntEnum):
    INTERNAL = 0
    PASSIVE = 1
    ACTIVE = 2
    CONSEQUENTIAL = 3
    PROHIBITED = 4


@dataclass(frozen=True)
class ToolSpec:
    name: str
    tier: RiskTier
    requires_approval: bool
    implemented: bool
    description: str


TOOL_SPECS: dict[str, ToolSpec] = {
    "dns_lookup": ToolSpec(
        "dns_lookup", RiskTier.PASSIVE, False, True, "DNS lookup and resolution checks"
    ),
    "subfinder": ToolSpec(
        "subfinder", RiskTier.PASSIVE, False, True, "Passive subdomain discovery"
    ),
    "http_get": ToolSpec("http_get", RiskTier.PASSIVE, False, True, "Single HTTP GET probe"),
    "http_methods": ToolSpec(
        "http_methods",
        RiskTier.PASSIVE,
        False,
        True,
        "Safe HTTP OPTIONS/Allow method discovery probe",
    ),
    "http_metadata_probe": ToolSpec(
        "http_metadata_probe",
        RiskTier.PASSIVE,
        False,
        True,
        "Safe metadata endpoint probe for deterministic product/version extraction",
    ),
    "http_crawl": ToolSpec(
        "http_crawl",
        RiskTier.ACTIVE,
        False,
        True,
        "Built-in same-origin HTML link crawler fallback",
    ),
    "httpx": ToolSpec(
        "httpx", RiskTier.PASSIVE, False, True, "HTTP probe and technology fingerprinting"
    ),
    "tls_check": ToolSpec(
        "tls_check", RiskTier.PASSIVE, False, True, "TLS handshake and certificate check"
    ),
    "nmap": ToolSpec("nmap", RiskTier.ACTIVE, False, True, "Port and service discovery scan"),
    "dir_enum": ToolSpec(
        "dir_enum", RiskTier.ACTIVE, False, True, "Directory and endpoint discovery"
    ),
    "ffuf": ToolSpec(
        "ffuf",
        RiskTier.ACTIVE,
        False,
        True,
        "Allowlisted wordlist content discovery via ffuf",
    ),
    "naabu": ToolSpec(
        "naabu",
        RiskTier.ACTIVE,
        False,
        True,
        "Scope-limited port discovery via naabu",
    ),
    "katana": ToolSpec(
        "katana",
        RiskTier.ACTIVE,
        False,
        True,
        "Allowlisted Katana crawl for scoped endpoint discovery",
    ),
    "vuln_scan": ToolSpec(
        "vuln_scan",
        RiskTier.CONSEQUENTIAL,
        True,
        True,
        "Safe-template vulnerability detection scan",
    ),
    "nuclei": ToolSpec(
        "nuclei",
        RiskTier.CONSEQUENTIAL,
        True,
        True,
        "Approval-gated Nuclei scan using pinned allowlisted templates only",
    ),
    "nuclei_validate": ToolSpec(
        "nuclei_validate",
        RiskTier.CONSEQUENTIAL,
        True,
        True,
        "Non-intrusive Nuclei validation using safe tags and pinned templates only",
    ),
    "whatweb": ToolSpec(
        "whatweb",
        RiskTier.PASSIVE,
        False,
        True,
        "Passive web technology fingerprinting via WhatWeb",
    ),
    "amass": ToolSpec(
        "amass",
        RiskTier.PASSIVE,
        False,
        True,
        "Passive subdomain discovery via Amass",
    ),
    "feroxbuster": ToolSpec(
        "feroxbuster",
        RiskTier.ACTIVE,
        False,
        True,
        "Allowlisted wordlist content discovery via feroxbuster",
    ),
    "gobuster": ToolSpec(
        "gobuster",
        RiskTier.ACTIVE,
        False,
        True,
        "Allowlisted wordlist content discovery via gobuster",
    ),
    "wpscan": ToolSpec(
        "wpscan",
        RiskTier.CONSEQUENTIAL,
        True,
        True,
        "Approval-gated WordPress surface analysis via WPScan",
    ),
    "nikto": ToolSpec(
        "nikto",
        RiskTier.CONSEQUENTIAL,
        True,
        True,
        "Approval-gated web server misconfiguration and file review via Nikto",
    ),
    "exploit_poc": ToolSpec(
        "exploit_poc",
        RiskTier.CONSEQUENTIAL,
        True,
        True,
        "Catalog proof-of-concept exploitation of confirmed validation results; "
        "copilot mode requires request approval, auto mode runs unattended",
    ),
}

PROHIBITED_METHODS: frozenset[str] = frozenset(
    {
        "exploit",
        "exploitation",
        "run_command",
        "shell",
        "command",
        "credential_attack",
        "brute_force",
        "password_spray",
        "persistence",
        "evasion",
        "stealth",
        "pivot",
        "pivoting",
        "privesc",
        "privilege_escalation",
        "data_exfiltration",
    }
)

DEFAULT_PROTOCOLS: dict[str, str] = {
    "dns_lookup": "udp",
    "subfinder": "udp",
    "http_get": "tcp",
    "http_crawl": "tcp",
    "http_methods": "tcp",
    "httpx": "tcp",
    "tls_check": "tcp",
    "dir_enum": "tcp",
    "ffuf": "tcp",
    "naabu": "tcp",
    "katana": "tcp",
    "vuln_scan": "tcp",
    "nuclei": "tcp",
    "nuclei_validate": "tcp",
    "whatweb": "tcp",
    "amass": "udp",
    "feroxbuster": "tcp",
    "gobuster": "tcp",
    "wpscan": "tcp",
    "nikto": "tcp",
    "exploit_poc": "tcp",
}

ALLOWED_AUTHORIZED_METHODS: frozenset[str] = frozenset(TOOL_SPECS)


class PolicyDecision(BaseModel):
    allowed: bool
    code: str
    reason: str
    target: str
    method: str
    resolved_ips: list[str] = Field(default_factory=list)
    risk_tier: int | None = None
    requires_approval: bool = False
    limits: dict[str, float | int] = Field(default_factory=dict)


def _decision(
    *,
    allowed: bool,
    code: str,
    reason: str,
    target: str,
    method: str,
    resolved_ips: list[str] | None = None,
    risk_tier: int | None = None,
    requires_approval: bool = False,
    limits: dict[str, float | int] | None = None,
) -> PolicyDecision:
    return PolicyDecision(
        allowed=allowed,
        code=code,
        reason=reason,
        target=target,
        method=method,
        resolved_ips=resolved_ips or [],
        risk_tier=risk_tier,
        requires_approval=requires_approval,
        limits=limits or {},
    )


def _port_matches(
    rule_ports: list[int] | None, port: int | None, *, require_explicit: bool
) -> bool:
    if not rule_ports:
        return True
    if port is None:
        return not require_explicit
    return port in rule_ports


def _protocol_matches(
    rule_protocols: list[str] | None, protocol: str | None, *, require_explicit: bool
) -> bool:
    if not rule_protocols:
        return True
    if protocol is None:
        return not require_explicit
    normalized = {item.lower() for item in rule_protocols}
    return protocol.lower() in normalized


class PolicyEngine:
    def __init__(
        self,
        dns_resolver: DNSResolver | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._dns_resolver = dns_resolver or default_dns_resolver
        self._clock = clock or (lambda: datetime.now(UTC))

    def evaluate_target(
        self,
        project: AssessmentProject,
        *,
        target: str,
        method: str,
        port: int | None = None,
        protocol: str | None = None,
        now: datetime | None = None,
    ) -> PolicyDecision:
        project = effective_project(project)  # type: ignore[assignment]
        method_key = method.strip().lower()
        spec = TOOL_SPECS.get(method_key)
        if method_key in PROHIBITED_METHODS:
            return _decision(
                allowed=False,
                code="prohibited_method",
                reason=f"Method '{method}' is prohibited and can never run",
                target=target,
                method=method,
                risk_tier=int(RiskTier.PROHIBITED),
            )
        if spec is None or method_key in PROHIBITED_METHODS:
            return _decision(
                allowed=False,
                code="unknown_method",
                reason=f"Unknown or unregistered method '{method}'",
                target=target,
                method=method,
            )
        if not spec.implemented:
            return _decision(
                allowed=False,
                code="method_not_implemented",
                reason=f"Method '{method}' is not implemented",
                target=target,
                method=method,
                risk_tier=int(spec.tier),
            )

        try:
            resolved = resolve_target(target, self._dns_resolver)
        except ScopeError as exc:
            return _decision(
                allowed=False,
                code=exc.code,
                reason=str(exc),
                target=target,
                method=method,
                risk_tier=int(spec.tier),
            )

        resolved_ips = [str(ip) for ip in resolved.ips]
        effective_port = port if port is not None else resolved.port
        effective_protocol = (protocol or DEFAULT_PROTOCOLS.get(method_key) or "").lower() or None

        if any(is_metadata_ip(ip) for ip in resolved.ips):
            return _decision(
                allowed=False,
                code="target_forbidden_metadata",
                reason="Cloud metadata addresses are always denied",
                target=target,
                method=method,
                resolved_ips=resolved_ips,
                risk_tier=int(spec.tier),
            )

        auth = project.authorization
        if auth is None:
            return _decision(
                allowed=False,
                code="missing_authorization",
                reason="Project has no authorization record",
                target=target,
                method=method,
                resolved_ips=resolved_ips,
                risk_tier=int(spec.tier),
            )

        restrictions = project.restrictions or {}
        denied_methods = restrictions.get("denied_methods")
        if isinstance(denied_methods, list) and method_key in denied_methods:
            return _decision(
                allowed=False,
                code="method_denied_by_project",
                reason=f"Method '{method}' is denied by project restrictions",
                target=target,
                method=method,
                resolved_ips=resolved_ips,
                risk_tier=int(spec.tier),
            )

        try:
            auth_patterns = [parse_pattern(value) for value in auth.authorized_targets]
        except ScopeError as exc:
            return _decision(
                allowed=False,
                code="invalid_authorization",
                reason=f"Authorization target list is invalid: {exc}",
                target=target,
                method=method,
                resolved_ips=resolved_ips,
                risk_tier=int(spec.tier),
            )

        parsed_rules: list[tuple[ScopeRule, TargetPattern]] = []
        for rule in project.scope_rules:
            try:
                parsed_rules.append((rule, parse_pattern(rule.target_value, rule.target_type)))
            except ScopeError as exc:
                return _decision(
                    allowed=False,
                    code="invalid_scope_rule",
                    reason=f"Scope rule {rule.id} is invalid: {exc}",
                    target=target,
                    method=method,
                    resolved_ips=resolved_ips,
                    risk_tier=int(spec.tier),
                )

        special_ips = [ip for ip in resolved.ips if is_special_ip(ip)]
        if special_ips:
            explicitly_scoped = False
            for rule, pattern in parsed_rules:
                if rule.action != "allow":
                    continue
                if all(is_explicit_special_pattern(pattern, ip) for ip in special_ips):
                    explicitly_scoped = True
                    break
                if (
                    not resolved.is_ip
                    and resolved.host == "localhost"
                    and pattern.target_type == "domain"
                    and pattern.domain == "localhost"
                    and not pattern.wildcard
                ):
                    explicitly_scoped = True
                    break
            if not explicitly_scoped:
                return _decision(
                    allowed=False,
                    code="target_special_not_explicitly_scoped",
                    reason=(
                        "Loopback/link-local targets require an explicit IP or localhost "
                        "scope allow rule"
                    ),
                    target=target,
                    method=method,
                    resolved_ips=resolved_ips,
                    risk_tier=int(spec.tier),
                )

        if not any(matches_allow(pattern, resolved) for pattern in auth_patterns):
            return _decision(
                allowed=False,
                code="target_outside_authorization",
                reason="Target is outside the authorization record's authorized targets",
                target=target,
                method=method,
                resolved_ips=resolved_ips,
                risk_tier=int(spec.tier),
            )

        for rule, pattern in parsed_rules:
            if rule.action != "exclude":
                continue
            if rule.methods and method_key not in rule.methods:
                continue
            if not matches_exclude(pattern, resolved):
                continue
            if not _port_matches(rule.ports, effective_port, require_explicit=False):
                continue
            if not _protocol_matches(rule.protocols, effective_protocol, require_explicit=False):
                continue
            return _decision(
                allowed=False,
                code="target_excluded",
                reason=f"Target is excluded by scope rule {rule.id}",
                target=target,
                method=method,
                resolved_ips=resolved_ips,
                risk_tier=int(spec.tier),
            )

        allow_rules = [(rule, pattern) for rule, pattern in parsed_rules if rule.action == "allow"]
        target_matched = [
            (rule, pattern) for rule, pattern in allow_rules if matches_allow(pattern, resolved)
        ]
        if not target_matched:
            return _decision(
                allowed=False,
                code="target_out_of_scope",
                reason="Target is not covered by any allow scope rule",
                target=target,
                method=method,
                resolved_ips=resolved_ips,
                risk_tier=int(spec.tier),
            )

        port_matched = [
            (rule, pattern)
            for rule, pattern in target_matched
            if _port_matches(rule.ports, effective_port, require_explicit=True)
        ]
        if not port_matched:
            return _decision(
                allowed=False,
                code="port_not_in_scope",
                reason="Port is not allowed by the matching scope rules",
                target=target,
                method=method,
                resolved_ips=resolved_ips,
                risk_tier=int(spec.tier),
            )

        protocol_matched = [
            (rule, pattern)
            for rule, pattern in port_matched
            if _protocol_matches(rule.protocols, effective_protocol, require_explicit=True)
        ]
        if not protocol_matched:
            return _decision(
                allowed=False,
                code="protocol_not_in_scope",
                reason="Protocol is not allowed by the matching scope rules",
                target=target,
                method=method,
                resolved_ips=resolved_ips,
                risk_tier=int(spec.tier),
            )

        method_matched = [
            (rule, pattern)
            for rule, pattern in protocol_matched
            if not rule.methods or method_key in rule.methods
        ]
        if not method_matched:
            return _decision(
                allowed=False,
                code="method_not_in_scope",
                reason="Method is not allowed by the matching scope rules",
                target=target,
                method=method,
                resolved_ips=resolved_ips,
                risk_tier=int(spec.tier),
            )

        rate_limits = [
            float(rule.max_rate_per_second)
            for rule, _ in method_matched
            if rule.max_rate_per_second is not None
        ]
        concurrency_limits = [
            int(rule.max_concurrency)
            for rule, _ in method_matched
            if rule.max_concurrency is not None
        ]
        project_rate = restrictions.get("max_rate_per_second")
        if isinstance(project_rate, int | float) and not isinstance(project_rate, bool):
            rate_limits.append(float(project_rate))
        project_concurrency = restrictions.get("max_concurrency")
        if isinstance(project_concurrency, int) and not isinstance(project_concurrency, bool):
            concurrency_limits.append(project_concurrency)

        limits: dict[str, float | int] = {}
        if rate_limits:
            limits["max_rate_per_second"] = min(rate_limits)
        if concurrency_limits:
            limits["max_concurrency"] = min(concurrency_limits)

        if method_key == "exploit_poc":
            requires_approval = project.exploitation_mode != "auto"
        else:
            recon_policy = str(
                getattr(project, "recon_approval_policy", None)
                or getattr(project, "default_recon_approval_policy", None)
                or DEFAULT_RECON_APPROVAL_POLICY
            ).lower()
            if recon_policy == "auto":
                requires_approval = False
            elif recon_policy == "active":
                requires_approval = spec.tier >= RiskTier.ACTIVE
            elif recon_policy == "consequential":
                requires_approval = spec.tier >= RiskTier.CONSEQUENTIAL
            else:
                requires_approval = spec.tier >= RiskTier.CONSEQUENTIAL

        return _decision(
            allowed=True,
            code="allowed",
            reason="Target and method are authorized by scope and authorization policy",
            target=target,
            method=method,
            resolved_ips=resolved_ips,
            risk_tier=int(spec.tier),
            requires_approval=requires_approval,
            limits=limits,
        )

    def check_redirect(
        self,
        project: AssessmentProject,
        *,
        source_target: str,
        redirect_url: str,
        method: str,
        protocol: str | None = None,
        now: datetime | None = None,
    ) -> PolicyDecision:
        try:
            _, port = extract_host_port(redirect_url)
        except ScopeError as exc:
            return _decision(
                allowed=False,
                code="redirect_out_of_scope",
                reason=f"Invalid redirect URL '{redirect_url}': {exc}",
                target=redirect_url,
                method=method,
            )
        decision = self.evaluate_target(
            project,
            target=redirect_url,
            method=method,
            port=port,
            protocol=protocol,
            now=now,
        )
        if decision.allowed:
            return decision
        return _decision(
            allowed=False,
            code="redirect_out_of_scope",
            reason=f"Redirect from '{source_target}' to '{redirect_url}' denied: {decision.reason}",
            target=redirect_url,
            method=method,
            resolved_ips=decision.resolved_ips,
            risk_tier=decision.risk_tier,
        )

    def check_budget(
        self,
        project: AssessmentProject,
        *,
        steps_used: int = 0,
        runtime_minutes: float = 0.0,
        requests_this_second: float = 0.0,
    ) -> PolicyDecision:
        project = effective_project(project)  # type: ignore[assignment]
        restrictions = project.restrictions or {}
        checks: tuple[tuple[str, str, float], ...] = (
            ("max_steps", "step_budget_exceeded", float(steps_used)),
            ("max_runtime_minutes", "runtime_budget_exceeded", runtime_minutes),
            ("max_rate_per_second", "rate_budget_exceeded", requests_this_second),
        )
        for key, code, used in checks:
            limit = restrictions.get(key)
            if (
                isinstance(limit, int | float)
                and not isinstance(limit, bool)
                and used >= float(limit)
            ):
                return _decision(
                    allowed=False,
                    code=code,
                    reason=f"Project budget '{key}' exceeded ({used} >= {limit})",
                    target="",
                    method="",
                )
        return _decision(
            allowed=True,
            code="allowed",
            reason="Within project budgets",
            target="",
            method="",
        )
