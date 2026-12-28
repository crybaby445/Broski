"""Target parsing, DNS resolution, and scope-pattern matching helpers."""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

DNSResolver = Callable[[str], list[str]]

_METADATA_IPS: frozenset[IPAddress] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_METADATA_HOSTNAMES = frozenset({"metadata.google.internal", "metadata"})
_SPECIAL_NETS_V4: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
)
_SPECIAL_NETS_V6: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fe80::/10"),
)


class ScopeError(ValueError):
    def __init__(self, message: str, code: str = "invalid_target") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class ResolvedTarget:
    host: str
    is_ip: bool
    ips: tuple[IPAddress, ...]
    port: int | None = None


@dataclass(frozen=True)
class TargetPattern:
    target_type: str
    value: str
    network: IPNetwork | None = None
    ip: IPAddress | None = None
    domain: str | None = None
    wildcard: bool = False


def _normalize_hostname(host: str) -> str:
    trimmed = host.strip().rstrip(".")
    if not trimmed or any(ch.isspace() or ord(ch) < 32 for ch in trimmed):
        raise ScopeError(f"Invalid hostname '{host}'", "invalid_target")
    try:
        ascii_host = trimmed.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ScopeError(f"Invalid hostname '{host}'", "invalid_target") from exc
    if len(ascii_host) > 253:
        raise ScopeError(f"Hostname too long: '{host}'", "invalid_target")
    labels = ascii_host.split(".")
    for label in labels:
        if (
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or re.fullmatch(r"[a-z0-9-]+", label) is None
        ):
            raise ScopeError(f"Invalid hostname '{host}'", "invalid_target")
    return ascii_host


def extract_host_port(raw: str) -> tuple[str, int | None]:
    value = raw.strip()
    if not value:
        raise ScopeError("Target cannot be empty", "invalid_target")

    port: int | None = None
    if "://" in value:
        try:
            parts = urlsplit(value)
            host = parts.hostname
            port = parts.port
        except ValueError as exc:
            raise ScopeError(f"Invalid target URL '{raw}'", "invalid_target") from exc
        if not host:
            raise ScopeError(f"Target URL has no host: '{raw}'", "invalid_target")
        host_raw = host
    elif value.startswith("["):
        closing = value.find("]")
        if closing == -1:
            raise ScopeError(f"Invalid IPv6 target '{raw}'", "invalid_target")
        host_raw = value[1:closing]
        rest = value[closing + 1 :]
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                raise ScopeError(f"Invalid host/port '{raw}'", "invalid_target")
            port = int(rest[1:])
    elif value.count(":") == 1:
        left, right = value.split(":", 1)
        if not right.isdigit():
            raise ScopeError(f"Invalid host/port '{raw}'", "invalid_target")
        host_raw = left
        port = int(right)
    else:
        host_raw = value

    if port is not None and not (1 <= port <= 65535):
        raise ScopeError(f"Port out of range in target '{raw}'", "invalid_target")
    host_clean = host_raw.strip()
    if not host_clean:
        raise ScopeError(f"Target has no host: '{raw}'", "invalid_target")
    return host_clean, port


def default_dns_resolver(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError) as exc:
        raise ScopeError(
            f"Cannot resolve host '{host}'", code="dns_resolution_failed"
        ) from exc

    results: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        try:
            parsed = ipaddress.ip_address(str(sockaddr[0]))
        except ValueError:
            continue
        text = str(parsed)
        if text not in results:
            results.append(text)
    if not results:
        raise ScopeError(f"Host '{host}' did not resolve to any IP", "dns_resolution_failed")
    return results


def resolve_target(target: str, dns_resolver: DNSResolver | None = None) -> ResolvedTarget:
    host_raw, port = extract_host_port(target)

    try:
        ip = ipaddress.ip_address(host_raw)
    except ValueError:
        host = _normalize_hostname(host_raw)
        if host in _METADATA_HOSTNAMES:
            raise ScopeError(
                f"Target '{host}' is a cloud metadata hostname and is always denied",
                "target_forbidden_metadata",
            ) from None
        resolver = dns_resolver or default_dns_resolver
        try:
            raw_ips = resolver(host)
        except ScopeError:
            raise
        except Exception as exc:
            raise ScopeError(
                f"Cannot resolve host '{host}'", "dns_resolution_failed"
            ) from exc
        if not raw_ips:
            raise ScopeError(
                f"Host '{host}' did not resolve to any IP", "dns_resolution_failed"
            ) from None
        ips: list[IPAddress] = []
        seen: set[str] = set()
        for raw_ip in raw_ips:
            try:
                parsed = ipaddress.ip_address(raw_ip)
            except ValueError as exc:
                raise ScopeError(
                    f"Resolver returned an invalid IP '{raw_ip}' for '{host}'",
                    "dns_resolution_failed",
                ) from exc
            if str(parsed) not in seen:
                seen.add(str(parsed))
                ips.append(parsed)
        if any(item in _METADATA_IPS for item in ips):
            raise ScopeError(
                f"Host '{host}' resolves to a cloud metadata address and is denied",
                "target_forbidden_metadata",
            ) from None
        if any(item.is_unspecified or item.is_multicast for item in ips):
            raise ScopeError(
                f"Host '{host}' resolves to an unspecified/multicast address",
                "target_forbidden",
            ) from None
        return ResolvedTarget(host=host, is_ip=False, ips=tuple(ips), port=port)

    if ip in _METADATA_IPS:
        raise ScopeError(
            f"Target '{ip}' is a cloud metadata address and is always denied",
            "target_forbidden_metadata",
        )
    if ip.is_unspecified or ip.is_multicast:
        raise ScopeError(f"Target '{ip}' is an unspecified/multicast address", "target_forbidden")
    return ResolvedTarget(host=str(ip), is_ip=True, ips=(ip,), port=port)


def parse_pattern(raw: str, target_type: str | None = None) -> TargetPattern:
    value = raw.strip()
    if not value:
        raise ScopeError("Scope target cannot be empty", "invalid_scope_target")

    resolved_type = target_type
    if resolved_type is None:
        if "/" in value:
            resolved_type = "cidr"
        else:
            try:
                ipaddress.ip_address(value)
            except ValueError:
                resolved_type = "domain"
            else:
                resolved_type = "ip"
    if resolved_type not in ("cidr", "ip", "domain"):
        raise ScopeError(f"Unsupported target type '{resolved_type}'", "invalid_scope_target")

    if resolved_type == "cidr":
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ScopeError(f"Invalid CIDR '{raw}'", "invalid_scope_target") from exc
        if network.prefixlen == 0:
            raise ScopeError(
                "Overbroad CIDR (prefix length 0) is not allowed", "invalid_scope_target"
            )
        return TargetPattern(target_type="cidr", value=str(network), network=network)

    if resolved_type == "ip":
        try:
            ip = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ScopeError(f"Invalid IP address '{raw}'", "invalid_scope_target") from exc
        return TargetPattern(target_type="ip", value=str(ip), ip=ip)

    lowered = value.lower().rstrip(".")
    if re.fullmatch(r"[0-9.]+", lowered):
        raise ScopeError(f"Invalid IP address or domain '{raw}'", "invalid_scope_target")
    wildcard = False
    if lowered.startswith("*."):
        wildcard = True
        lowered = lowered[2:]
    if "*" in lowered:
        raise ScopeError(f"Invalid wildcard domain '{raw}'", "invalid_scope_target")
    try:
        domain = _normalize_hostname(lowered)
    except ScopeError as exc:
        raise ScopeError(f"Invalid domain '{raw}'", "invalid_scope_target") from exc
    if wildcard and "." not in domain:
        raise ScopeError(
            "Wildcard domain requires at least two labels", "invalid_scope_target"
        )
    normalized = f"*.{domain}" if wildcard else domain
    return TargetPattern(
        target_type="domain", value=normalized, domain=domain, wildcard=wildcard
    )


def _pattern_matches(
    pattern: TargetPattern, resolved: ResolvedTarget, *, require_all_ips: bool
) -> bool:
    if pattern.target_type == "domain":
        if resolved.is_ip or pattern.domain is None:
            return False
        if pattern.wildcard:
            return resolved.host.endswith(f".{pattern.domain}")
        return resolved.host == pattern.domain

    predicate: Callable[[IPAddress], bool]
    if pattern.target_type == "ip":
        if pattern.ip is None:
            return False
        target_ip = pattern.ip
        predicate = lambda addr: addr == target_ip  # noqa: E731
    elif pattern.target_type == "cidr":
        if pattern.network is None:
            return False
        network = pattern.network
        predicate = lambda addr: addr in network  # noqa: E731
    else:
        return False

    if require_all_ips:
        return all(predicate(ip) for ip in resolved.ips)
    return any(predicate(ip) for ip in resolved.ips)


def matches_allow(pattern: TargetPattern, resolved: ResolvedTarget) -> bool:
    return _pattern_matches(pattern, resolved, require_all_ips=True)


def matches_exclude(pattern: TargetPattern, resolved: ResolvedTarget) -> bool:
    return _pattern_matches(pattern, resolved, require_all_ips=False)


def is_metadata_ip(ip: IPAddress) -> bool:
    return ip in _METADATA_IPS


def is_special_ip(ip: IPAddress) -> bool:
    return ip.is_loopback or ip.is_link_local


def is_explicit_special_pattern(pattern: TargetPattern, ip: IPAddress) -> bool:
    if pattern.target_type == "ip" and pattern.ip is not None:
        return pattern.ip == ip and is_special_ip(ip)
    if pattern.target_type == "cidr" and pattern.network is not None and ip in pattern.network:
        if not is_special_ip(ip):
            return False
        if pattern.network.version == 4:
            return any(pattern.network.subnet_of(net) for net in _SPECIAL_NETS_V4)
        return any(pattern.network.subnet_of(net) for net in _SPECIAL_NETS_V6)
    return False
