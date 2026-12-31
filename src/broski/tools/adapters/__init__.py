"""Tool adapter registry."""

from __future__ import annotations

from broski.tools.adapters.amass import AmassAdapter
from broski.tools.adapters.dir_enum import DirEnumAdapter
from broski.tools.adapters.dns_lookup import DnsLookupAdapter
from broski.tools.adapters.exploit_poc import ExploitPocAdapter
from broski.tools.adapters.feroxbuster import FeroxbusterAdapter
from broski.tools.adapters.ffuf import FfufAdapter
from broski.tools.adapters.gobuster import GobusterAdapter
from broski.tools.adapters.http_crawl import HttpCrawlAdapter
from broski.tools.adapters.http_get import HttpGetAdapter
from broski.tools.adapters.http_metadata_probe import HttpMetadataProbeAdapter
from broski.tools.adapters.http_methods import HttpMethodsAdapter
from broski.tools.adapters.httpx_probe import HttpxAdapter
from broski.tools.adapters.katana import KatanaAdapter
from broski.tools.adapters.naabu import NaabuAdapter
from broski.tools.adapters.nikto import NiktoAdapter
from broski.tools.adapters.nmap import NmapAdapter
from broski.tools.adapters.nuclei import NucleiAdapter
from broski.tools.adapters.nuclei_validation import NucleiValidationAdapter
from broski.tools.adapters.subfinder import SubfinderAdapter
from broski.tools.adapters.tls_check import TlsCheckAdapter
from broski.tools.adapters.vuln_scan import VulnScanAdapter
from broski.tools.adapters.whatweb import WhatwebAdapter
from broski.tools.adapters.wpscan import WpscanAdapter
from broski.tools.base import ToolAdapter

_ADAPTERS: dict[str, ToolAdapter] = {
    adapter.method: adapter
    for adapter in (
        DnsLookupAdapter(),
        HttpGetAdapter(),
        HttpCrawlAdapter(),
        HttpMethodsAdapter(),
        HttpMetadataProbeAdapter(),
        TlsCheckAdapter(),
        NmapAdapter(),
        DirEnumAdapter(),
        FfufAdapter(),
        HttpxAdapter(),
        NaabuAdapter(),
        SubfinderAdapter(),
        KatanaAdapter(),
        VulnScanAdapter(),
        NucleiAdapter(),
        NucleiValidationAdapter(),
        WhatwebAdapter(),
        AmassAdapter(),
        FeroxbusterAdapter(),
        GobusterAdapter(),
        WpscanAdapter(),
        NiktoAdapter(),
        ExploitPocAdapter(),
    )
}


def get_adapter(method: str) -> ToolAdapter | None:
    return _ADAPTERS.get(method)


def list_adapter_methods() -> list[str]:
    return sorted(_ADAPTERS)
