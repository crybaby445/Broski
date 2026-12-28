from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from broski.api.app import create_app
from broski.core.config import Settings
from broski.db.session import create_db_engine, create_session_factory, init_db
from broski.domain.policy import TOOL_SPECS, RiskTier
from broski.tools.adapters import get_adapter
from broski.tools.worker import JobWorker

PORT = 8080


@contextmanager
def _client_worker(
    settings: Settings,
) -> Iterator[tuple[TestClient, JobWorker]]:
    engine = create_db_engine(settings)
    init_db(engine)
    factory = create_session_factory(engine)
    app = create_app(settings)
    worker = JobWorker(settings, factory)
    try:
        with TestClient(app) as client:
            yield client, worker
    finally:
        engine.dispose()


def _settings_with_tools(settings: Settings, **overrides: Any) -> Settings:
    return settings.model_copy(
        update={"tools": settings.tools.model_copy(update=overrides)}
    )


def _setup_project(
    client: TestClient,
    *,
    methods: list[str],
    target_type: str = "ip",
    target_value: str = "127.0.0.1",
    ports: list[int] | None = None,
    protocols: list[str] | None = None,
    authorized_targets: list[str] | None = None,
) -> str:
    created = client.post("/api/projects", json={"name": "External More Lab"})
    assert created.status_code == 201
    project_id: str = created.json()["id"]
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            "authorizer": "Jane Doe",
            "approval_reference": "ENG-1200",
            "authorized_targets": authorized_targets or ["127.0.0.1/32"],
            "allowed_methods": methods,
        },
    )
    assert auth.status_code == 200
    rule = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "allow",
            "target_type": target_type,
            "target_value": target_value,
            "ports": [PORT] if ports is None else ports,
            "protocols": protocols or ["tcp"],
            "confirm": True,
        },
    )
    assert rule.status_code == 201
    return project_id


def _script(tmp_path: Path, name: str, version_line: str, body: str) -> Path:
    script = tmp_path / name
    script.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "-version" ] || [ "$1" = "-V" ]; then\n'
        f"  printf '%s\\n' '{version_line}'\n"
        "  exit 0\n"
        "fi\n"
        f"{body}\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def test_new_external_catalog_and_safe_wordlist(settings: Settings) -> None:
    assert TOOL_SPECS["ffuf"].tier == RiskTier.ACTIVE
    assert TOOL_SPECS["naabu"].tier == RiskTier.ACTIVE
    assert TOOL_SPECS["httpx"].tier == RiskTier.PASSIVE
    assert TOOL_SPECS["subfinder"].tier == RiskTier.PASSIVE
    for method in ("ffuf", "httpx", "naabu", "subfinder"):
        assert get_adapter(method) is not None

    wordlist = settings.tools.ffuf_wordlist
    path = Path(wordlist)
    if not path.is_absolute():
        path = Path(__file__).resolve().parents[1] / path
    assert path.is_file()
    entries = [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert entries
    assert "robots.txt" in entries
    assert all(".." not in entry and "://" not in entry for entry in entries)


def test_ffuf_adapter_wordlist_scope_filter_and_evidence(
    tmp_path: Path, settings: Settings
) -> None:
    entries = [
        {
            "input": {"FUZZ": base64.b64encode(b"admin").decode()},
            "status": 403,
            "length": 12,
            "content-type": "text/html",
            "url": f"http://127.0.0.1:{PORT}/admin",
        },
        {
            "input": {"FUZZ": base64.b64encode(b"robots.txt").decode()},
            "status": 200,
            "length": 30,
            "content-type": "text/plain",
            "url": f"http://127.0.0.1:{PORT}/robots.txt",
        },
        {
            "input": {"FUZZ": "secret"},
            "status": 200,
            "length": 10,
            "url": "http://evil.example.net/secret",
        },
    ]
    jsonl = "\n".join(json.dumps(entry) for entry in entries)
    script = _script(
        tmp_path,
        "fake_ffuf",
        "ffuf version: 2.1.0-dev",
        f"cat <<'EOF'\n{jsonl}\nEOF",
    )
    test_settings = _settings_with_tools(
        settings,
        ffuf_path=str(script),
        ffuf_expected_version="2.1.0-dev",
    )
    with _client_worker(test_settings) as (client, worker):
        project_id = _setup_project(
            client, methods=["ffuf"], ports=[PORT], protocols=["tcp"]
        )
        rejected = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "ffuf",
                "target": "127.0.0.1",
                "port": PORT,
                "protocol": "tcp",
                "parameters": {"wordlist": "/etc/passwd"},
            },
        )
        assert rejected.status_code == 422
        assert rejected.json()["code"] == "invalid_parameters"

        submitted = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "ffuf",
                "target": "127.0.0.1",
                "port": PORT,
                "protocol": "tcp",
            },
        )
        assert submitted.status_code == 202
        assert worker.run_once() is True
        job = client.get(f"/api/jobs/{submitted.json()['id']}").json()
        assert job["status"] == "succeeded"
        summary = job["result_summary"]["summary"]
        assert summary["discovered_count"] == 2
        assert {item["path"] for item in summary["discovered"]} == {
            "/admin",
            "/robots.txt",
        }
        assert len(summary["skipped_out_of_scope"]) == 1
        assert summary["wordlist"].endswith("wordlists/common.txt")
        command = summary["command"]
        assert "-w" in command
        assert "-json" in command
        assert "-rate" in command
        assert "-t" in command
        assert "FUZZ" in command[command.index("-u") + 1]
        evidence = job["evidence"][0]
        assert evidence["kind"] == "ffuf_json"
        assert evidence["filename"] == "ffuf.jsonl"
        raw = (test_settings.app.data_dir / evidence["artifact_path"]).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == evidence["sha256"]
        services = client.get(f"/api/projects/{project_id}/services").json()
        assert any(service["port"] == PORT for service in services)


def test_httpx_adapter_fingerprint_and_scope_filter(
    tmp_path: Path, settings: Settings
) -> None:
    entries = [
        {
            "url": f"http://127.0.0.1:{PORT}/",
            "host": "127.0.0.1",
            "status_code": 200,
            "title": "Lab",
            "webserver": "LabServer/1.0",
            "content_type": "text/html",
            "tech": ["Python"],
        },
        {
            "url": "http://evil.example.net/",
            "host": "evil.example.net",
            "status_code": 200,
        },
    ]
    jsonl = "\n".join(json.dumps(entry) for entry in entries)
    script = _script(
        tmp_path,
        "fake_httpx",
        "httpx version: 1.6.0",
        f"cat <<'EOF'\n{jsonl}\nEOF",
    )
    test_settings = _settings_with_tools(
        settings,
        httpx_path=str(script),
        httpx_expected_version="1.6.0",
    )
    with _client_worker(test_settings) as (client, worker):
        project_id = _setup_project(
            client, methods=["httpx"], ports=[PORT], protocols=["tcp"]
        )
        submitted = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "httpx",
                "target": "127.0.0.1",
                "port": PORT,
                "protocol": "tcp",
            },
        )
        assert submitted.status_code == 202
        assert worker.run_once() is True
        job = client.get(f"/api/jobs/{submitted.json()['id']}").json()
        assert job["status"] == "succeeded"
        summary = job["result_summary"]["summary"]
        assert summary["result_count"] == 1
        result = summary["results"][0]
        assert result["status_code"] == 200
        assert result["title"] == "Lab"
        assert result["webserver"] == "LabServer/1.0"
        assert result["tech"] == ["Python"]
        assert len(summary["skipped_out_of_scope"]) == 1
        command = summary["command"]
        assert "-json" in command
        assert "-nc" in command
        assert "-duc" in command
        assert job["evidence"][0]["kind"] == "httpx_json"
        services = client.get(f"/api/projects/{project_id}/services").json()
        assert services[0]["product"] == "LabServer/1.0"


def test_naabu_adapter_ports_scope_filter_and_services(
    tmp_path: Path, settings: Settings
) -> None:
    entries = [
        {"host": "127.0.0.1", "port": PORT, "protocol": "tcp", "tls": False},
        {"host": "127.0.0.1", "port": 443, "protocol": "tcp", "tls": True},
        {"host": "evil.example.net", "port": 8080, "protocol": "tcp", "tls": False},
    ]
    jsonl = "\n".join(json.dumps(entry) for entry in entries)
    script = _script(
        tmp_path,
        "fake_naabu",
        "naabu version: 2.3.0",
        f"cat <<'EOF'\n{jsonl}\nEOF",
    )
    test_settings = _settings_with_tools(
        settings,
        naabu_path=str(script),
        naabu_expected_version="2.3.0",
    )
    with _client_worker(test_settings) as (client, worker):
        project_id = _setup_project(
            client, methods=["naabu"], ports=[PORT], protocols=["tcp"]
        )
        submitted = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "naabu",
                "target": "127.0.0.1",
                "port": PORT,
                "protocol": "tcp",
            },
        )
        assert submitted.status_code == 202
        assert worker.run_once() is True
        job = client.get(f"/api/jobs/{submitted.json()['id']}").json()
        assert job["status"] == "succeeded"
        summary = job["result_summary"]["summary"]
        assert summary["port_count"] == 1
        assert summary["ports"][0]["port"] == PORT
        reasons = {item["reason"] for item in summary["skipped_out_of_scope"]}
        assert reasons == {"out_of_scope_host", "out_of_scope_port"}
        command = summary["command"]
        assert "-p" in command
        assert command[command.index("-p") + 1] == str(PORT)
        assert "-json" in command
        assert job["evidence"][0]["kind"] == "naabu_json"
        services = client.get(f"/api/projects/{project_id}/services").json()
        assert [service["port"] for service in services] == [PORT]


def test_subfinder_adapter_discovery_leads_only(
    tmp_path: Path, settings: Settings, monkeypatch: Any
) -> None:
    monkeypatch.setattr(
        "broski.domain.policy.default_dns_resolver",
        lambda host: ["10.0.0.5"],
    )
    entries = [
        {"host": "api.app.example.com", "source": "crtsh", "ip": "10.0.0.5"},
        {"host": "api.app.example.com", "source": "crtsh", "ip": "10.0.0.5"},
        {"host": "www.app.example.com", "source": "dns"},
    ]
    jsonl = "\n".join(json.dumps(entry) for entry in entries)
    script = _script(
        tmp_path,
        "fake_subfinder",
        "subfinder version: 2.7.0",
        f"cat <<'EOF'\n{jsonl}\nEOF",
    )
    test_settings = _settings_with_tools(
        settings,
        subfinder_path=str(script),
        subfinder_expected_version="2.7.0",
    )
    with _client_worker(test_settings) as (client, worker):
        project_id = _setup_project(
            client,
            methods=["subfinder"],
            target_type="domain",
            target_value="app.example.com",
            ports=[],
            protocols=["udp"],
            authorized_targets=["app.example.com"],
        )
        submitted = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "subfinder",
                "target": "app.example.com",
                "protocol": "udp",
            },
        )
        assert submitted.status_code == 202, submitted.text
        assert worker.run_once() is True
        job = client.get(f"/api/jobs/{submitted.json()['id']}").json()
        assert job["status"] == "succeeded"
        summary = job["result_summary"]["summary"]
        assert summary["subdomain_count"] == 2
        assert [item["host"] for item in summary["subdomains"]] == [
            "api.app.example.com",
            "www.app.example.com",
        ]
        assert "scope/authorization still applies" in summary["note"]
        command = summary["command"]
        assert command[command.index("-d") + 1] == "app.example.com"
        assert "-json" in command
        assert job["evidence"][0]["kind"] == "subfinder_json"
        assets = client.get(f"/api/projects/{project_id}/assets").json()
        assert [asset["identifier"] for asset in assets] == ["app.example.com"]
        assert client.get(f"/api/projects/{project_id}/findings").json() == []
