"""Tool adapter registry."""

from __future__ import annotations

from broski.tools.adapters.dir_enum import DirEnumAdapter
from broski.tools.adapters.dns_lookup import DnsLookupAdapter
from broski.tools.adapters.http_get import HttpGetAdapter
from broski.tools.adapters.nmap import NmapAdapter
from broski.tools.adapters.tls_check import TlsCheckAdapter
from broski.tools.adapters.vuln_scan import VulnScanAdapter
from broski.tools.base import ToolAdapter

_ADAPTERS: dict[str, ToolAdapter] = {
    adapter.method: adapter
    for adapter in (
        DnsLookupAdapter(),
        HttpGetAdapter(),
        TlsCheckAdapter(),
        NmapAdapter(),
        DirEnumAdapter(),
        VulnScanAdapter(),
    )
}


def get_adapter(method: str) -> ToolAdapter | None:
    return _ADAPTERS.get(method)


def list_adapter_methods() -> list[str]:
    return sorted(_ADAPTERS)
