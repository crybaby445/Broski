from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from broski.core.config import IntelSettings
from broski.domain.exploit_catalog import applicable_exploits
from broski.domain.intel import LocalIntelProvider
from broski.domain.recon import extract_endpoints
from broski.domain.validation_rules import assess_research_item
from broski.tools.adapters.fingerprint import (
    derive_product_version,
    extract_links,
    extract_title,
)
from broski.tools.adapters.http_get import HttpGetAdapter


def test_fingerprint_and_link_helpers_for_tomcat_page() -> None:
    body = (
        "<html><head><title>Apache Tomcat/9.0.97</title></head>"
        "<body><a href='/docs/'>Docs</a><a href='/manager/html'>Manager</a>"
        "<form action='/examples/servlets/servlet/HelloWorldExample'></form></body></html>"
    )
    assert extract_title(body) == "Apache Tomcat/9.0.97"
    product, version = derive_product_version(
        "Apache Tomcat/9.0.97", "Server: Apache-Coyote/1.1"
    )
    assert product == "Apache Tomcat"
    assert version == "9.0.97"
    links = extract_links("http://10.10.1.13:8081/", body)
    urls = [item["url"] for item in links]
    assert "http://10.10.1.13:8081/docs/" in urls
    assert "http://10.10.1.13:8081/manager/html" in urls
    assert any("/examples/servlets/servlet/HelloWorldExample" in url for url in urls)


def test_extract_endpoints_from_nikto_findings_and_http_links() -> None:
    nikto_endpoints = extract_endpoints(
        {
            "target_url": "http://10.10.1.13:8081/",
            "findings": [
                {"id": "006525", "path": "/manager/html", "message": "Manager"},
                {"id": "003399", "path": "/docs/", "message": "Docs"},
                {"id": "999990", "path": "OPTIONS", "message": "Methods"},
            ],
        }
    )
    assert {item["path"] for item in nikto_endpoints} == {"/manager/html", "/docs/"}
    link_endpoints = extract_endpoints(
        {
            "target_url": "http://10.10.1.13:8081/",
            "links": [
                {"url": "http://10.10.1.13:8081/examples/", "path": "/examples/"}
            ],
        }
    )
    assert [item["url"] for item in link_endpoints] == [
        "http://10.10.1.13:8081/examples/"
    ]


def test_behavior_and_modern_tomcat_intel_and_exploit_applicability() -> None:
    evidence_id = "ev-put"
    evidence = {
        "id": evidence_id,
        "kind": "http_methods",
        "details_preview": json.dumps(
            {
                "url": "http://10.10.1.13:8081/broski-options-probe.txt",
                "headers": {"allow": "GET, HEAD, POST, PUT, DELETE, OPTIONS"},
            }
        ),
    }
    dossier = {
        "fingerprint_texts": ["Apache Tomcat/9.0.97", "http response"],
        "assets": [{"id": "asset-1", "identifier": "10.10.1.13"}],
        "services": [
            {
                "id": "svc-1",
                "asset_id": "asset-1",
                "port": 8081,
                "protocol": "tcp",
                "name": "http",
                "product": "Apache Tomcat",
                "version": "9.0.97",
            }
        ],
        "findings": [],
        "evidence": [evidence],
    }
    snapshot = (
        Path(__file__).resolve().parents[1] / "config" / "intel" / "cve_snapshot.json"
    )
    intel = LocalIntelProvider(IntelSettings(snapshot_path=str(snapshot))).query(dossier)
    assert intel.status == "ok"
    record_ids = {record.record_id for record in intel.records}
    assert "http-put-file-write" in record_ids
    assert "tomcat-cve-2025-24813" in record_ids
    assert "tomcat-cve-2024-50379" in record_ids
    assert "tomcat-cve-2017-12617" not in record_ids

    by_id = {record.record_id: record for record in intel.records}
    behavior_record = by_id["http-put-file-write"]
    behavior = SimpleNamespace(
        title=behavior_record.title,
        research_type="vulnerability",
        cve_refs=[],
        cwe_refs=list(behavior_record.cwe_refs),
        severity=behavior_record.severity,
        cvss_score=behavior_record.cvss_score,
        confidence="low",
        known_exploitation=behavior_record.known_exploitation,
        validation_status="needs_review",
        source="llm:test",
        references=[dict(ref) for ref in behavior_record.references],
        evidence_ids=[evidence_id],
        finding_ids=[],
        product="Apache Tomcat",
        version="9.0.97",
        port=8081,
        protocol="tcp",
        service="http",
        asset_id="asset-1",
        asset_identifier="10.10.1.13",
        details={
            "knowledge_key": "http-put-file-write",
            "intel_id": "http-put-file-write",
            "llm_generated": True,
        },
    )
    assert behavior.cwe_refs == ["CWE-434"]
    assert behavior.evidence_ids == [evidence_id]
    assert behavior.port == 8081

    record = assess_research_item(behavior, dossier, {})
    assert record.verdict == "confirmed"
    assert record.confidence == "high"
    assert any(
        check["name"] == "http_put_enabled" and check["met"] is True
        for check in record.details.get("precondition_checks", [])
    )
    specs = applicable_exploits(behavior)
    assert [spec.exploit_id for spec in specs] == ["http-put-file-write-poc"]

    cve_item = SimpleNamespace(
        title="Apache Tomcat 9.0.97 affected by CVE-2017-12617",
        cve_refs=["CVE-2017-12617"],
        details={"knowledge_key": "tomcat-cve-2017-12617"},
    )
    assert [spec.exploit_id for spec in applicable_exploits(cve_item)] == [
        "tomcat-cve-2017-12617-poc"
    ]

    modern_record = by_id["tomcat-cve-2025-24813"]
    modern_item = SimpleNamespace(
        title=f"{modern_record.title} (CVE-2025-24813)",
        research_type="vulnerability",
        cve_refs=["CVE-2025-24813"],
        cwe_refs=list(modern_record.cwe_refs),
        severity=modern_record.severity,
        cvss_score=modern_record.cvss_score,
        confidence="low",
        known_exploitation=modern_record.known_exploitation,
        validation_status="needs_review",
        source="llm:test",
        references=[dict(ref) for ref in modern_record.references],
        evidence_ids=[evidence_id],
        finding_ids=[],
        product="Apache Tomcat",
        version="9.0.97",
        details={
            "knowledge_key": modern_record.record_id,
            "intel_id": modern_record.record_id,
        },
    )
    record = assess_research_item(modern_item, dossier, {})
    assert record.verdict == "inconclusive"
    assert any(
        check["name"] == "session_persistence_or_partial_put"
        and check["met"] is False
        for check in record.details.get("precondition_checks", [])
    )


def test_http_get_adapter_exposes_title_product_version_and_links(monkeypatch: object) -> None:
    from broski.tools.adapters import http_get as http_get_module
    from broski.tools.adapters.common import HttpFetchOutcome
    from broski.tools.http_client import FetchedResponse

    body = (
        b"<html><head><title>Apache Tomcat/9.0.97</title></head>"
        b"<body><a href='/docs/'>docs</a></body></html>"
    )
    response = FetchedResponse(
        url="http://127.0.0.1:8080/",
        status_code=200,
        headers={"content-type": "text/html", "server": "Apache-Coyote/1.1"},
        header_items=[],
        body=body,
        truncated=False,
    )

    def fake_fetch(context: object, target: object, **kwargs: object) -> HttpFetchOutcome:
        return HttpFetchOutcome(response=response, redirects=[], blocked_redirect=None)

    monkeypatch.setattr(http_get_module, "fetch_with_redirects", fake_fetch)  # type: ignore[attr-defined]
    import tempfile
    from pathlib import Path

    from broski.core.config import AppSettings, Settings, WorkerSettings
    from broski.db.models import AssessmentProject
    from broski.domain.policy import PolicyEngine
    from broski.tools.base import ToolContext

    tmp = Path(tempfile.mkdtemp())
    settings = Settings(
        app=AppSettings(data_dir=tmp / "data"),
        worker=WorkerSettings(inline=False),
    )
    project = AssessmentProject(id="p1", name="Fingerprint", status="draft")
    context = ToolContext(
        job_id="job-1",
        project_id="p1",
        method="http_get",
        target="127.0.0.1",
        host="127.0.0.1",
        resolved_ips=["127.0.0.1"],
        port=8080,
        protocol="tcp",
        parameters={},
        limits={},
        workspace=tmp,
        data_dir=tmp / "data",
        settings=settings.tools,
        policy_engine=PolicyEngine(),
        project=project,
    )
    result = HttpGetAdapter().execute(context)
    assert result.summary["title"] == "Apache Tomcat/9.0.97"
    assert result.summary["product"] == "Apache Tomcat"
    assert result.summary["version"] == "9.0.97"
    assert result.summary["links"] == [{"url": "http://127.0.0.1:8080/docs/", "path": "/docs/"}]
    assert result.services[0].product == "Apache Tomcat"
    assert result.services[0].version == "9.0.97"


def test_loop_tool_availability_rejects_broken_httpx_and_missing_katana(tmp_path: Path) -> None:

    from broski.agents.loop import _tool_available
    from broski.core.config import ToolSettings

    root = tmp_path
    bad_httpx = root / "fake_httpx_bad"
    bad_httpx.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(2)\n")
    bad_httpx.chmod(0o755)
    good_httpx = root / "fake_httpx_good"
    good_httpx.write_text(
        "#!/usr/bin/env python3\nprint('httpx version 1.6.0')\n"
    )
    good_httpx.chmod(0o755)
    missing_katana = root / "missing_katana"
    settings = ToolSettings(
        httpx_path=str(bad_httpx), katana_path=str(missing_katana)
    )
    assert _tool_available("http_get", settings) is True
    assert _tool_available("http_crawl", settings) is True
    assert _tool_available("httpx", settings) is False
    assert _tool_available("katana", settings) is False
    good_settings = ToolSettings(httpx_path=str(good_httpx))
    assert _tool_available("httpx", good_settings) is True


def test_http_crawl_adapter_discovers_same_origin_links(tmp_path: Path) -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread
    from types import SimpleNamespace

    from broski.core.config import AppSettings, Settings, WorkerSettings
    from broski.db.models import AssessmentProject
    from broski.tools.adapters.http_crawl import HttpCrawlAdapter
    from broski.tools.base import ToolContext

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/":
                body = (
                    b"<html><head><title>Tomcat/9.0.97</title></head>"
                    b"<body><a href='/docs/'>Docs</a>"
                    b"<a href='http://evil.example/'>External</a></body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Server", "Apache-Coyote/1.1")
            elif self.path == "/docs/":
                body = b"<html><head><title>Docs</title></head><body>docs</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
            else:
                body = b"not found"
                self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = int(server.server_address[1])
    tmp = tmp_path
    tmp.mkdir(parents=True, exist_ok=True)
    try:
        settings = Settings(
            app=AppSettings(data_dir=tmp / "data"),
            worker=WorkerSettings(inline=False),
        )
        project = AssessmentProject(id="p1", name="Crawl", status="draft")
        context = ToolContext(
            job_id="job-crawl",
            project_id="p1",
            method="http_crawl",
            target="127.0.0.1",
            host="127.0.0.1",
            resolved_ips=["127.0.0.1"],
            port=port,
            protocol="tcp",
            parameters={},
            limits={},
            workspace=tmp,
            data_dir=tmp / "data",
            settings=settings.tools,
            policy_engine=SimpleNamespace(
                evaluate_target=lambda *args, **kwargs: SimpleNamespace(allowed=True)
            ),
            project=project,
        )
        result = HttpCrawlAdapter().execute(context)
        assert result.evidence_kind == "http_crawl"
        paths = [item["path"] for item in result.summary["results"]]
        assert "/" in paths
        assert "/docs/" in paths
        assert all("evil.example" not in item["url"] for item in result.summary["results"])
        assert result.summary["product"] == "Apache Tomcat"
        assert result.summary["version"] == "9.0.97"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_response_requires_https_detects_sslmode_and_redirect() -> None:
    from broski.tools.http_client import response_requires_https

    assert response_requires_https(
        200,
        {"content-type": "text/html"},
        b"<h1>Error</h1><p>This web server is running in SSL mode. "
        b"Try the URL https://example:10000/ instead.</p>",
    )
    assert response_requires_https(
        302, {"location": "https://10.10.1.13:10000/"}, b""
    )
    assert not response_requires_https(200, {}, b"normal html page")


def test_http_get_auto_switches_to_https(tmp_path: Path, monkeypatch: object) -> None:
    from broski.core.config import AppSettings, Settings, WorkerSettings
    from broski.db.models import AssessmentProject
    from broski.domain.policy import PolicyEngine
    from broski.tools.adapters import common as common_module
    from broski.tools.adapters.http_get import HttpGetAdapter
    from broski.tools.base import ToolContext
    from broski.tools.http_client import FetchedResponse

    def fake_fetch(target, *, resolved_ip, timeout, max_body_bytes, method="GET", **kwargs):
        if target.scheme == "http":
            body = (
                b"<h1>Error</h1><p>This web server is running in SSL mode. "
                b"Try the URL https://container:10000/ instead.</p>"
            )
        else:
            body = b"<html><title>Webmin 1.910</title></html>"
        return FetchedResponse(
            url=target.display_url,
            status_code=200,
            headers={"server": "MiniServ/1.910"},
            header_items=[("server", "MiniServ/1.910")],
            body=body,
            truncated=False,
        )

    monkeypatch.setattr(common_module, "fetch_pinned", fake_fetch)  # type: ignore[attr-defined]
    settings = Settings(
        app=AppSettings(data_dir=tmp_path / "data"),
        worker=WorkerSettings(inline=False),
    )
    project = AssessmentProject(id="p1", name="TLS Lab", status="draft")
    context = ToolContext(
        job_id="job-tls",
        project_id="p1",
        method="http_get",
        target="10.10.1.13",
        host="10.10.1.13",
        resolved_ips=["10.10.1.13"],
        port=10000,
        protocol="tcp",
        parameters={},
        limits={},
        workspace=tmp_path,
        data_dir=tmp_path / "data",
        settings=settings.tools,
        policy_engine=PolicyEngine(),
        project=project,
    )
    result = HttpGetAdapter().execute(context)
    assert result.summary["requested_url"] == "http://10.10.1.13:10000/"
    assert result.summary["final_url"] == "https://10.10.1.13:10000/"
    assert result.summary["scheme_switched"] is True
    assert result.services[0].name == "https"


def test_dir_enum_filters_catch_all_responses(tmp_path: Path, monkeypatch: object) -> None:
    from broski.core.config import AppSettings, Settings, WorkerSettings
    from broski.db.models import AssessmentProject
    from broski.domain.policy import PolicyEngine
    from broski.tools.adapters import common as common_module
    from broski.tools.adapters import dir_enum as dir_enum_module
    from broski.tools.adapters.dir_enum import DirEnumAdapter
    from broski.tools.base import ToolContext
    from broski.tools.http_client import FetchedResponse

    body = b"<h1>Error - Document follows</h1><p>SSL mode notice</p>"
    def fake_fetch(target, *, resolved_ip, timeout, max_body_bytes, method="GET", **kwargs):
        return FetchedResponse(
            url=target.display_url,
            status_code=200,
            headers={"content-type": "text/html"},
            header_items=[("content-type", "text/html")],
            body=body,
            truncated=False,
        )
    monkeypatch.setattr(common_module, "fetch_pinned", fake_fetch)  # type: ignore[attr-defined]
    monkeypatch.setattr(dir_enum_module, "fetch_pinned", fake_fetch)  # type: ignore[attr-defined]
    settings = Settings(
        app=AppSettings(data_dir=tmp_path / "data"),
        worker=WorkerSettings(inline=False),
    )
    project = AssessmentProject(id="p1", name="Catchall Lab", status="draft")
    context = ToolContext(
        job_id="job-dir",
        project_id="p1",
        method="dir_enum",
        target="10.10.1.13",
        host="10.10.1.13",
        resolved_ips=["10.10.1.13"],
        port=10000,
        protocol="tcp",
        parameters={},
        limits={},
        workspace=tmp_path,
        data_dir=tmp_path / "data",
        settings=settings.tools,
        policy_engine=PolicyEngine(),
        project=project,
    )
    result = DirEnumAdapter().execute(context)
    assert result.summary["discovered_count"] == 0
    assert result.summary["catch_all_filtered_count"] == 5


def test_miniserv_intel_matches_webmin_version() -> None:
    dossier = {
        "fingerprint_texts": ["MiniServ/1.910", "http"],
        "services": [
            {
                "id": "svc-1",
                "asset_id": "asset-1",
                "port": 10000,
                "protocol": "tcp",
                "name": "http",
                "product": "MiniServ/1.910",
                "version": None,
            }
        ],
        "findings": [],
        "evidence": [],
    }
    snapshot = (
        Path(__file__).resolve().parents[1] / "config" / "intel" / "cve_snapshot.json"
    )
    from broski.core.config import IntelSettings
    from broski.domain.intel import LocalIntelProvider
    result = LocalIntelProvider(IntelSettings(snapshot_path=str(snapshot))).query(dossier)
    ids = {record.record_id for record in result.records}
    assert "webmin-cve-2019-15107" in ids
