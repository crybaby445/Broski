from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

from broski.core.config import IntelSettings
from broski.domain.intel import IntelQueryResult, IntelRecord
from broski.domain.intel_online import WebResearchClientProvider
from broski.web_research import service as service_module


class _FakeResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self.payload = payload

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, Any]:
        return self.payload


def test_web_research_service_lookup_and_token(monkeypatch: Any) -> None:
    seen: list[dict[str, Any]] = []

    class _Provider:
        def query(self, dossier: dict[str, Any]) -> IntelQueryResult:
            seen.append(dossier)
            return IntelQueryResult(
                status="ok",
                provider="fake-online",
                records=[
                    IntelRecord(
                        record_id="cve-2019-15107",
                        kind="cve",
                        title="Webmin issue",
                        description="desc",
                        product="Webmin",
                        cve_id="CVE-2019-15107",
                        matched_services=tuple(dossier["services"]),
                    )
                ],
            )

    monkeypatch.setenv("BROSKI_WEB_RESEARCH_TOKEN", "secret")
    monkeypatch.setattr(service_module, "_provider", lambda _settings: _Provider())
    app = service_module.create_web_research_app(IntelSettings())
    client = TestClient(app)
    assert client.get("/health").status_code == 200

    denied = client.post(
        "/lookup",
        json={"services": [{"product": "MiniServ", "version": "1.910"}]},
    )
    assert denied.status_code == 401

    allowed = client.post(
        "/lookup",
        headers={"X-Web-Research-Token": "secret"},
        json={
            "services": [
                {
                    "id": "svc-1",
                    "name": "https",
                    "product": "MiniServ",
                    "version": "1.910",
                    "port": 10000,
                }
            ],
            "fingerprint_texts": ["MiniServ/1.910"],
        },
    )
    assert allowed.status_code == 200
    body = allowed.json()
    assert body["status"] == "ok"
    assert body["records"][0]["cve_id"] == "CVE-2019-15107"
    assert seen and "asset_id" not in seen[0]["services"][0]


def test_web_research_client_provider_maps_service_context(monkeypatch: Any) -> None:
    calls: list[dict[str, Any]] = []

    class _Client:
        def post(self, url: str, **kwargs: Any) -> _FakeResponse:
            calls.append({"url": url, **kwargs})
            return _FakeResponse(
                {
                    "status": "ok",
                    "provider": "composite",
                    "errors": [],
                    "records": [
                        {
                            "intel_id": "cve-2019-15107",
                            "kind": "cve",
                            "cve_id": "CVE-2019-15107",
                            "title": "Webmin issue",
                            "description": "desc",
                            "product": "MiniServ",
                            "matched_services": [
                                {
                                    "id": "svc-1",
                                    "product": "MiniServ",
                                    "version": "1.910",
                                }
                            ],
                        }
                    ],
                }
            )

    monkeypatch.setenv("BROSKI_WEB_RESEARCH_TOKEN", "secret")
    settings = IntelSettings(web_research_url="http://web-research:8090")
    provider = WebResearchClientProvider(settings, client=_Client())  # type: ignore[arg-type]
    dossier = {
        "services": [
            {
                "id": "svc-1",
                "asset_id": "asset-1",
                "port": 10000,
                "protocol": "tcp",
                "name": "https",
                "product": "MiniServ",
                "version": "1.910",
            }
        ],
        "fingerprint_texts": ["MiniServ/1.910"],
    }
    result = provider.query(dossier)
    assert result.status == "ok"
    assert result.records[0].cve_id == "CVE-2019-15107"
    assert result.records[0].matched_services[0]["asset_id"] == "asset-1"
    assert calls[0]["url"] == "http://web-research:8090/lookup"
    assert calls[0]["headers"]["X-Web-Research-Token"] == "secret"
    assert "asset_id" not in calls[0]["json"]["services"][0]
