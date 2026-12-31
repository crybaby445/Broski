from __future__ import annotations

from typing import Any

from broski.core.config import IntelSettings
from broski.domain.intel import build_intel_provider
from broski.domain.intel_online import NvdIntelProvider


class _FakeNvdClient:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def get(self, url: str, **kwargs: Any) -> Any:
        self.calls.append({"url": url, **kwargs})

        class _Response:
            def raise_for_status(self) -> None:
                return None

            def json(self) -> dict[str, Any]:
                return {
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": "CVE-2025-24813",
                                "descriptions": [
                                    {"lang": "en", "value": "Apache Tomcat partial PUT issue."}
                                ],
                                "metrics": {
                                    "cvssMetricV31": [
                                        {"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}
                                    ]
                                },
                                "weaknesses": [{"description": [{"value": "CWE-502"}]}],
                                "configurations": [
                                    {
                                        "nodes": [
                                            {
                                                "cpeMatch": [
                                                    {
                                                        "vulnerable": True,
                                                        "criteria": (
                                                            "cpe:2.3:a:apache:tomcat:"
                                                            "*:*:*:*:*:*:*:*"
                                                        ),
                                                        "versionStartIncluding": "9.0.0",
                                                        "versionEndIncluding": "9.0.98",
                                                    }
                                                ]
                                            }
                                        ]
                                    }
                                ],
                                "references": [
                                    {
                                        "source": "NVD",
                                        "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-24813",
                                    }
                                ],
                            }
                        }
                    ]
                }

        return _Response()


def test_nvd_provider_matches_observed_version_range() -> None:
    settings = IntelSettings(online_enabled=True, max_records=10)
    client = _FakeNvdClient()
    provider = NvdIntelProvider(settings, client=client)  # type: ignore[arg-type]
    dossier = {
        "services": [
            {
                "id": "svc-1",
                "asset_id": "asset-1",
                "port": 8080,
                "protocol": "tcp",
                "name": "http",
                "product": "Apache Tomcat",
                "version": "9.0.97",
            }
        ]
    }
    result = provider.query(dossier)
    assert result.status == "ok"
    assert [record.cve_id for record in result.records] == ["CVE-2025-24813"]
    record = result.records[0]
    assert record.cvss_score == 9.8
    assert record.cwe_refs == ("CWE-502",)
    assert record.references[0]["url"].startswith("https://nvd.nist.gov/")
    assert record.matched_services[0]["version"] == "9.0.97"
    assert client.calls[0]["params"]["keywordSearch"] == "Apache Tomcat"


def test_online_disabled_uses_local_provider_only() -> None:
    provider = build_intel_provider(IntelSettings(online_enabled=False))
    assert provider.name == "local_snapshot"


def test_osv_provider_parses_cve_aliases() -> None:
    from broski.domain.intel_online import OsvIntelProvider

    class _Resp:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return {
                "vulns": [
                    {
                        "id": "OSV-2025-1",
                        "aliases": ["CVE-2025-0001"],
                        "summary": "Test issue",
                        "details": "Details",
                        "references": [
                            {"type": "ADVISORY", "url": "https://osv.dev/vulnerability/OSV-2025-1"}
                        ],
                    }
                ]
            }

    class _Client:
        def post(self, url: str, **kwargs: Any) -> _Resp:
            return _Resp()

    provider = OsvIntelProvider(IntelSettings(), client=_Client())  # type: ignore[arg-type]
    result = provider.query({"services": [{"id": "s1", "product": "testpkg", "version": "1.2.3"}]})
    assert result.status == "ok"
    assert result.records[0].cve_id == "CVE-2025-0001"
    assert result.records[0].references[0]["url"].startswith("https://osv.dev/")
