from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from broski.db.models import AssessmentProject, AuthorizationRecord, ScopeRule
from broski.domain.policy import PolicyEngine
from broski.domain.scope import ScopeError

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)


def _rule(
    rule_id: str,
    *,
    action: str = "allow",
    target_type: str = "cidr",
    target_value: str = "10.0.0.0/24",
    ports: list[int] | None = None,
    protocols: list[str] | None = None,
    methods: list[str] | None = None,
    max_rate_per_second: float | None = None,
    max_concurrency: int | None = None,
) -> ScopeRule:
    return ScopeRule(
        id=rule_id,
        project_id="p1",
        action=action,
        target_type=target_type,
        target_value=target_value,
        ports=ports,
        protocols=protocols,
        methods=methods,
        max_rate_per_second=max_rate_per_second,
        max_concurrency=max_concurrency,
    )


def _project(
    *,
    rules: list[ScopeRule] | None = None,
    authorized_targets: list[str] | None = None,
    restrictions: dict[str, Any] | None = None,
    auth: bool = True,
    recon_policy: str = "consequential",
) -> AssessmentProject:
    project = AssessmentProject(
        id="p1",
        name="Project",
        status="active",
        restrictions=restrictions or {},
        default_recon_approval_policy=recon_policy,
    )
    if auth:
        project.authorization = AuthorizationRecord(
            id="a1",
            project_id="p1",
            authorizer="Auth",
            approval_reference="REF",
            authorized_targets=authorized_targets or ["10.0.0.0/24"],
        )
    else:
        project.authorization = None
    project.scope_rules = rules if rules is not None else [_rule("r1")]
    return project


def _engine(
    mapping: dict[str, list[str]] | None = None,
    *,
    now: datetime = NOW,
) -> PolicyEngine:
    def resolver(host: str) -> list[str]:
        if mapping and host in mapping:
            return mapping[host]
        raise ScopeError(f"Cannot resolve host '{host}'", "dns_resolution_failed")

    return PolicyEngine(dns_resolver=resolver, clock=lambda: now)


def test_allowed_target_within_scope() -> None:
    decision = _engine().evaluate_target(
        _project(),
        target="10.0.0.5",
        method="http_get",
        port=80,
        protocol="tcp",
        now=NOW,
    )
    assert decision.allowed is True
    assert decision.code == "allowed"
    assert decision.risk_tier == 1
    assert decision.requires_approval is False
    assert decision.resolved_ips == ["10.0.0.5"]


def test_out_of_scope_target_is_denied() -> None:
    project = _project(authorized_targets=["10.0.0.0/16"])
    decision = _engine().evaluate_target(
        project, target="10.0.1.5", method="http_get", port=80, protocol="tcp", now=NOW
    )
    assert decision.allowed is False
    assert decision.code == "target_out_of_scope"


def test_authorization_cap_blocks_broader_scope_rule() -> None:
    project = _project(
        rules=[_rule("r1", target_value="10.0.0.0/16")],
        authorized_targets=["10.0.0.0/24"],
    )
    decision = _engine().evaluate_target(
        project, target="10.0.1.5", method="http_get", port=80, protocol="tcp", now=NOW
    )
    assert decision.allowed is False
    assert decision.code == "target_outside_authorization"


def test_excluded_target_and_port_are_denied() -> None:
    project = _project(
        rules=[
            _rule("r1"),
            _rule("r2", action="exclude", target_type="ip", target_value="10.0.0.9"),
            _rule("r3", action="exclude", ports=[443]),
        ]
    )
    engine = _engine()

    excluded_ip = engine.evaluate_target(
        project, target="10.0.0.9", method="http_get", port=80, protocol="tcp", now=NOW
    )
    assert excluded_ip.code == "target_excluded"

    excluded_port = engine.evaluate_target(
        project, target="10.0.0.5", method="http_get", port=443, protocol="tcp", now=NOW
    )
    assert excluded_port.code == "target_excluded"

    allowed_port = engine.evaluate_target(
        project, target="10.0.0.5", method="http_get", port=80, protocol="tcp", now=NOW
    )
    assert allowed_port.allowed is True


def test_port_protocol_and_method_scope_restrictions() -> None:
    project = _project(
        rules=[
            _rule(
                "r1",
                ports=[80],
                protocols=["tcp"],
                methods=["http_get"],
            )
        ]
    )
    engine = _engine()

    allowed = engine.evaluate_target(
        project, target="10.0.0.5", method="http_get", port=80, protocol="tcp", now=NOW
    )
    assert allowed.allowed is True

    bad_port = engine.evaluate_target(
        project, target="10.0.0.5", method="http_get", port=443, protocol="tcp", now=NOW
    )
    assert bad_port.code == "port_not_in_scope"

    bad_protocol = engine.evaluate_target(
        project, target="10.0.0.5", method="dns_lookup", port=80, protocol="udp", now=NOW
    )
    assert bad_protocol.code == "protocol_not_in_scope"

    bad_method = engine.evaluate_target(
        project, target="10.0.0.5", method="nmap", port=80, protocol="tcp", now=NOW
    )
    assert bad_method.code == "method_not_in_scope"

    url_port = engine.evaluate_target(
        project, target="http://10.0.0.5:443/", method="http_get", now=NOW
    )
    assert url_port.code == "port_not_in_scope"


def test_authorization_presence() -> None:
    engine = _engine()

    missing = engine.evaluate_target(
        _project(auth=False), target="10.0.0.5", method="http_get", port=80, protocol="tcp"
    )
    assert missing.code == "missing_authorization"


def test_prohibited_and_unknown_methods_are_denied() -> None:
    engine = _engine()
    project = _project()

    prohibited = engine.evaluate_target(
        project, target="10.0.0.5", method="exploit", port=80, protocol="tcp"
    )
    assert prohibited.allowed is False
    assert prohibited.code == "prohibited_method"
    assert prohibited.risk_tier == 4

    unknown = engine.evaluate_target(
        project, target="10.0.0.5", method="made_up_method", port=80, protocol="tcp"
    )
    assert unknown.code == "unknown_method"


def test_project_restrictions_and_limits() -> None:
    project = _project(
        rules=[_rule("r1", max_rate_per_second=2.0, max_concurrency=2)],
        restrictions={
            "denied_methods": ["nmap"],
            "max_rate_per_second": 5,
            "max_concurrency": 4,
        },
    )
    engine = _engine()

    denied = engine.evaluate_target(
        project, target="10.0.0.5", method="nmap", port=80, protocol="tcp", now=NOW
    )
    assert denied.code == "method_denied_by_project"

    allowed = engine.evaluate_target(
        project, target="10.0.0.5", method="http_get", port=80, protocol="tcp", now=NOW
    )
    assert allowed.allowed is True
    assert allowed.limits == {"max_rate_per_second": 2.0, "max_concurrency": 2}


def test_metadata_is_always_denied() -> None:
    project = _project(
        rules=[
            _rule(
                "r1",
                target_type="cidr",
                target_value="169.254.169.254/32",
            )
        ],
        authorized_targets=["169.254.169.254/32"],
    )
    decision = _engine().evaluate_target(
        project, target="169.254.169.254", method="http_get", port=80, protocol="tcp"
    )
    assert decision.allowed is False
    assert decision.code == "target_forbidden_metadata"

    hostname_project = _project(
        rules=[_rule("r1", target_type="domain", target_value="metadata.google.internal")],
        authorized_targets=["metadata.google.internal"],
    )
    hostname_decision = _engine().evaluate_target(
        hostname_project, target="metadata.google.internal", method="http_get"
    )
    assert hostname_decision.code == "target_forbidden_metadata"


def test_loopback_requires_explicit_scope() -> None:
    engine = _engine()

    implicit = engine.evaluate_target(
        _project(),
        target="127.0.0.1",
        method="http_get",
        port=80,
        protocol="tcp",
        now=NOW,
    )
    assert implicit.allowed is False
    assert implicit.code == "target_special_not_explicitly_scoped"

    explicit_project = _project(
        rules=[
            _rule(
                "r1",
                target_type="ip",
                target_value="127.0.0.1",
                methods=["http_get"],
            )
        ],
        authorized_targets=["127.0.0.1/32"],
    )
    explicit = engine.evaluate_target(
        explicit_project,
        target="127.0.0.1",
        method="http_get",
        port=80,
        protocol="tcp",
        now=NOW,
    )
    assert explicit.allowed is True


def test_dns_rebinding_and_out_of_scope_resolution_are_blocked() -> None:
    allowed_domain_project = _project(
        rules=[_rule("r1", target_type="domain", target_value="*.example.com")],
        authorized_targets=["*.example.com"],
    )

    normal = _engine({"app.example.com": ["10.0.0.5"]}).evaluate_target(
        allowed_domain_project,
        target="app.example.com",
        method="http_get",
        port=80,
        protocol="tcp",
        now=NOW,
    )
    assert normal.allowed is True

    to_metadata = _engine({"app.example.com": ["169.254.169.254"]}).evaluate_target(
        allowed_domain_project,
        target="app.example.com",
        method="http_get",
        port=80,
        protocol="tcp",
        now=NOW,
    )
    assert to_metadata.allowed is False
    assert to_metadata.code == "target_forbidden_metadata"

    to_loopback = _engine({"app.example.com": ["127.0.0.1"]}).evaluate_target(
        allowed_domain_project,
        target="app.example.com",
        method="http_get",
        port=80,
        protocol="tcp",
        now=NOW,
    )
    assert to_loopback.allowed is False
    assert to_loopback.code == "target_special_not_explicitly_scoped"

    excluded_resolution_project = _project(
        rules=[
            _rule("r1", target_type="domain", target_value="*.example.com"),
            _rule("r2", action="exclude", target_type="cidr", target_value="10.0.1.0/24"),
        ],
        authorized_targets=["*.example.com"],
    )
    to_excluded = _engine({"app.example.com": ["10.0.1.5"]}).evaluate_target(
        excluded_resolution_project,
        target="app.example.com",
        method="http_get",
        port=80,
        protocol="tcp",
        now=NOW,
    )
    assert to_excluded.allowed is False
    assert to_excluded.code == "target_excluded"

    unresolved = _engine({}).evaluate_target(
        allowed_domain_project, target="missing.example.com", method="http_get"
    )
    assert unresolved.code == "dns_resolution_failed"


def test_wildcard_domain_does_not_match_apex() -> None:
    project = _project(
        rules=[_rule("r1", target_type="domain", target_value="*.example.com")],
        authorized_targets=["example.com", "*.example.com"],
    )
    decision = _engine({"example.com": ["10.0.0.5"]}).evaluate_target(
        project, target="example.com", method="http_get", port=80, protocol="tcp", now=NOW
    )
    assert decision.allowed is False
    assert decision.code == "target_out_of_scope"


def test_redirect_escape_is_denied_and_in_scope_redirect_allowed() -> None:
    project = _project()
    engine = _engine()

    escaped = engine.check_redirect(
        project,
        source_target="http://10.0.0.5/",
        redirect_url="http://10.0.1.5/secret",
        method="http_get",
        now=NOW,
    )
    assert escaped.allowed is False
    assert escaped.code == "redirect_out_of_scope"

    metadata = engine.check_redirect(
        project,
        source_target="http://10.0.0.5/",
        redirect_url="http://169.254.169.254/latest/meta-data/",
        method="http_get",
        now=NOW,
    )
    assert metadata.allowed is False
    assert metadata.code == "redirect_out_of_scope"

    allowed = engine.check_redirect(
        project,
        source_target="http://10.0.0.5/",
        redirect_url="http://10.0.0.6/",
        method="http_get",
        now=NOW,
    )
    assert allowed.allowed is True


def test_vuln_scan_requires_approval_and_nmap_is_active_tier() -> None:
    engine = _engine()
    project = _project()

    vuln = engine.evaluate_target(
        project, target="10.0.0.5", method="vuln_scan", port=443, protocol="tcp", now=NOW
    )
    assert vuln.allowed is True
    assert vuln.risk_tier == 3
    assert vuln.requires_approval is True

    nmap = engine.evaluate_target(
        project, target="10.0.0.5", method="nmap", port=80, protocol="tcp", now=NOW
    )
    assert nmap.allowed is True
    assert nmap.risk_tier == 2
    assert nmap.requires_approval is False


def test_budget_checks() -> None:
    project = _project(
        restrictions={
            "max_steps": 2,
            "max_runtime_minutes": 10,
            "max_rate_per_second": 5,
        }
    )
    engine = _engine()

    within = engine.check_budget(
        project, steps_used=1, runtime_minutes=5, requests_this_second=1
    )
    assert within.allowed is True
    assert engine.check_budget(project, steps_used=2).code == "step_budget_exceeded"
    assert engine.check_budget(project, runtime_minutes=10).code == "runtime_budget_exceeded"
    assert engine.check_budget(project, requests_this_second=5).code == "rate_budget_exceeded"


def test_recon_approval_policies_default_auto_and_overrides() -> None:
    engine = _engine()
    project = _project(recon_policy="auto")
    for method in ("nmap", "nikto", "vuln_scan", "wpscan"):
        decision = engine.evaluate_target(
            project, target="10.0.0.5", method=method, port=443, protocol="tcp", now=NOW
        )
        assert decision.allowed is True
        assert decision.requires_approval is False

    project.default_recon_approval_policy = "consequential"
    consequential = engine.evaluate_target(
        project, target="10.0.0.5", method="nikto", port=443, protocol="tcp", now=NOW
    )
    active = engine.evaluate_target(
        project, target="10.0.0.5", method="nmap", port=443, protocol="tcp", now=NOW
    )
    assert consequential.requires_approval is True
    assert active.requires_approval is False

    project.default_recon_approval_policy = "active"
    active_gated = engine.evaluate_target(
        project, target="10.0.0.5", method="nmap", port=443, protocol="tcp", now=NOW
    )
    passive = engine.evaluate_target(
        project, target="10.0.0.5", method="http_get", port=443, protocol="tcp", now=NOW
    )
    assert active_gated.requires_approval is True
    assert passive.requires_approval is False
