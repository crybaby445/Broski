from __future__ import annotations

import pytest

from broski.domain.scope import (
    ScopeError,
    extract_host_port,
    matches_allow,
    matches_exclude,
    parse_pattern,
    resolve_target,
)


def test_parse_pattern_normalizes_cidr_and_domain() -> None:
    cidr = parse_pattern("10.10.10.5/24")
    assert cidr.target_type == "cidr"
    assert cidr.value == "10.10.10.0/24"

    wildcard = parse_pattern("*.Example.COM.")
    assert wildcard.target_type == "domain"
    assert wildcard.wildcard is True
    assert wildcard.value == "*.example.com"

    exact_ip = parse_pattern("192.168.1.10")
    assert exact_ip.target_type == "ip"
    assert exact_ip.value == "192.168.1.10"


@pytest.mark.parametrize("raw", ["0.0.0.0/0", "::/0", "*", "*.com", "not a host", "999.1.1.1"])
def test_parse_pattern_rejects_overbroad_or_invalid_targets(raw: str) -> None:
    with pytest.raises(ScopeError) as exc_info:
        parse_pattern(raw)
    assert exc_info.value.code == "invalid_scope_target"


def test_extract_host_port_forms() -> None:
    assert extract_host_port("https://Example.com:8443/path") == ("example.com", 8443)
    assert extract_host_port("10.0.0.1:8080") == ("10.0.0.1", 8080)
    assert extract_host_port("[2001:db8::1]:22") == ("2001:db8::1", 22)
    assert extract_host_port("http://host/path") == ("host", None)


def test_resolve_target_blocks_metadata_and_resolves_domains() -> None:
    with pytest.raises(ScopeError) as exc_info:
        resolve_target("169.254.169.254")
    assert exc_info.value.code == "target_forbidden_metadata"

    with pytest.raises(ScopeError) as exc_info:
        resolve_target("metadata.google.internal")
    assert exc_info.value.code == "target_forbidden_metadata"

    resolved = resolve_target("app.example.com", lambda host: ["10.0.0.5"])
    assert resolved.host == "app.example.com"
    assert [str(ip) for ip in resolved.ips] == ["10.0.0.5"]

    with pytest.raises(ScopeError) as exc_info:
        resolve_target("missing.example.com", lambda host: [])
    assert exc_info.value.code == "dns_resolution_failed"


def test_wildcard_matches_subdomains_only() -> None:
    wildcard = parse_pattern("*.example.com")
    subdomain = resolve_target("app.example.com", lambda host: ["10.0.0.5"])
    apex = resolve_target("example.com", lambda host: ["10.0.0.5"])

    assert matches_allow(wildcard, subdomain) is True
    assert matches_allow(wildcard, apex) is False
    assert matches_exclude(wildcard, subdomain) is True
    assert matches_exclude(wildcard, apex) is False
