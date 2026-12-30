from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from broski.agents.skills import get_skill
from broski.api.app import create_app
from broski.core.config import Settings
from broski.db.session import create_db_engine, create_session_factory, init_db
from broski.domain.policy import TOOL_SPECS, RiskTier
from broski.tools.adapters import get_adapter
from broski.tools.worker import JobWorker

TARGET_PORT = 8080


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
    port: int = TARGET_PORT,
) -> str:
    created = client.post(
        "/api/projects",
        json={
            "name": "External Tool Lab",
            "default_recon_approval_policy": "consequential",
        },
    )
    assert created.status_code == 201
    project_id: str = created.json()["id"]
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            "authorizer": "Jane Doe",
            "approval_reference": "ENG-1",
            "authorized_targets": ["127.0.0.1/32"],
        },
    )
    assert auth.status_code == 200
    rule = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "allow",
            "target_type": "ip",
            "target_value": "127.0.0.1",
            "ports": [port],
            "protocols": ["tcp"],
            "methods": methods,
            "confirm": True,
        },
    )
    assert rule.status_code == 201
    return project_id


def _fake_katana(tmp_path: Path, port: int) -> Path:
    script = tmp_path / "fake_katana"
    script.write_text(
        f"""#!/bin/sh
if [ "$1" = "-version" ]; then
  printf '\\033[34mINF\\033[0m Katana v1.0.0\\n'
  exit 0
fi
cat <<'EOF'
{{"request":{{"method":"GET","endpoint":"http://127.0.0.1:{port}/app"}},"response":{{"status_code":200}}}}
{{"request":{{"method":"GET","endpoint":"http://127.0.0.1:{port}/login"}},"response":{{"status_code":302}}}}
{{"request":{{"method":"GET","endpoint":"http://evil.example.net/secret"}},"response":{{"status_code":200}}}}
EOF
""",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def _fake_nuclei(tmp_path: Path, port: int) -> Path:
    entries = [
        {
            "template-id": "safe-server-disclosure",
            "info": {
                "name": "Server Header Disclosure",
                "author": ["broski"],
                "severity": "info",
                "description": "Detects Server headers",
                "classification": {
                    "cwe-id": ["CWE-200"],
                    "cve-id": ["CVE-2025-1234"],
                    "cvss-score": 5.3,
                },
                "tags": ["safe", "headers"],
            },
            "type": "http",
            "host": f"http://127.0.0.1:{port}",
            "matched-at": f"http://127.0.0.1:{port}/",
            "matcher-name": "server-header",
            "extracted-results": ["Server: Fake"],
        },
        {
            "template-id": "safe-missing-csp",
            "info": {
                "name": "Missing Content-Security-Policy Header",
                "severity": "low",
                "description": "CSP header absent",
            },
            "type": "http",
            "host": f"http://127.0.0.1:{port}",
            "matched-at": f"http://127.0.0.1:{port}/",
            "matcher-name": "negative",
        },
        {
            "template-id": "out-of-scope-template",
            "info": {"name": "Out Of Scope", "severity": "high"},
            "type": "http",
            "host": "http://evil.example.net",
            "matched-at": "http://evil.example.net/",
        },
    ]
    jsonl = "\n".join(json.dumps(entry) for entry in entries)
    script = tmp_path / "fake_nuclei"
    script.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "-version" ]; then\n'
        '  echo "Nuclei Engine Version: v3.1.0"\n'
        "  exit 0\n"
        "fi\n"
        "cat <<'EOF'\n"
        f"{jsonl}\n"
        "EOF\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


def test_external_tool_catalog_and_template_directory(settings: Settings) -> None:
    assert TOOL_SPECS["katana"].tier == RiskTier.ACTIVE
    assert TOOL_SPECS["katana"].requires_approval is False
    assert TOOL_SPECS["nuclei"].tier == RiskTier.CONSEQUENTIAL
    assert TOOL_SPECS["nuclei"].requires_approval is True
    for method in ("katana", "nuclei"):
        assert get_adapter(method) is not None
        assert method in get_skill(settings, "recon-loop-planning").manifest.allowed_methods

    templates_dir = settings.tools.nuclei_templates_dir
    path = Path(templates_dir)
    if not path.is_absolute():
        path = Path(__file__).resolve().parents[1] / path
    assert path.is_dir()
    templates = sorted([*path.rglob("*.yaml"), *path.rglob("*.yml")])
    assert templates
    assert any(item.name.startswith("safe-") for item in templates)


def test_katana_adapter_crawl_jsonl_scope_filter_and_evidence(
    tmp_path: Path, settings: Settings
) -> None:
    script = _fake_katana(tmp_path, TARGET_PORT)
    test_settings = _settings_with_tools(
        settings,
        katana_path=str(script),
        katana_expected_version="v1.0.0",
    )
    with _client_worker(test_settings) as (client, worker):
        project_id = _setup_project(client, methods=["katana"])
        submitted = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "katana",
                "target": "127.0.0.1",
                "port": TARGET_PORT,
                "protocol": "tcp",
                "parameters": {"depth": 2},
            },
        )
        assert submitted.status_code == 202
        job = submitted.json()
        assert job["status"] == "queued"
        assert job["requires_approval"] is False
        assert job["risk_tier"] == 2

        assert worker.run_once() is True
        finished = client.get(f"/api/jobs/{job['id']}").json()
        assert finished["status"] == "succeeded"
        summary = finished["result_summary"]["summary"]
        assert "Katana" in summary["tool_version"]
        assert "\x1b" not in summary["tool_version"]
        assert summary["depth"] == 2
        assert summary["rate_limit"] == 5
        assert summary["concurrency"] == 2
        assert summary["discovered_count"] == 2
        urls = {item["url"] for item in summary["endpoints"]}
        assert urls == {
            f"http://127.0.0.1:{TARGET_PORT}/app",
            f"http://127.0.0.1:{TARGET_PORT}/login",
        }
        assert len(summary["skipped_out_of_scope"]) == 1
        assert summary["skipped_out_of_scope"][0]["url"].startswith(
            "http://evil.example.net/"
        )
        command = summary["command"]
        assert "-fs" in command and "fqdn" in command
        assert "-rl" in command and "-c" in command
        assert finished["result_summary"]["finding_ids"] == []

        evidence = finished["evidence"][0]
        assert evidence["kind"] == "katana_jsonl"
        assert evidence["filename"] == "katana.jsonl"
        artifact = test_settings.app.data_dir / evidence["artifact_path"]
        raw = artifact.read_bytes()
        assert b"http://127.0.0.1:8080/app" in raw
        assert hashlib.sha256(raw).hexdigest() == evidence["sha256"]
        services = client.get(f"/api/projects/{project_id}/services").json()
        assert any(service["port"] == TARGET_PORT for service in services)


def test_katana_parameter_and_version_guardrails(tmp_path: Path, settings: Settings) -> None:
    script = _fake_katana(tmp_path, TARGET_PORT)
    test_settings = _settings_with_tools(
        settings,
        katana_path=str(script),
        katana_expected_version="v9.9.9",
    )
    with _client_worker(test_settings) as (client, worker):
        project_id = _setup_project(client, methods=["katana"])
        invalid = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "katana",
                "target": "127.0.0.1",
                "port": TARGET_PORT,
                "protocol": "tcp",
                "parameters": {"depth": 99},
            },
        )
        assert invalid.status_code == 422
        assert invalid.json()["code"] == "invalid_parameters"

        submitted = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "katana",
                "target": "127.0.0.1",
                "port": TARGET_PORT,
                "protocol": "tcp",
            },
        )
        assert submitted.status_code == 202
        assert worker.run_once() is True
        job = client.get(f"/api/jobs/{submitted.json()['id']}").json()
        assert job["status"] == "failed"
        assert "version mismatch" in job["error"]
        assert job["evidence"] == []
        audit = client.get(f"/api/projects/{project_id}/audit").json()
        assert any(event["action"] == "job.failed" for event in audit)


def test_nuclei_adapter_approval_jsonl_findings_and_evidence(
    tmp_path: Path, settings: Settings
) -> None:
    script = _fake_nuclei(tmp_path, TARGET_PORT)
    test_settings = _settings_with_tools(
        settings,
        nuclei_path=str(script),
        nuclei_expected_version="v3.1.0",
    )
    with _client_worker(test_settings) as (client, worker):
        project_id = _setup_project(client, methods=["nuclei"])

        arbitrary_template = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "nuclei",
                "target": "127.0.0.1",
                "port": TARGET_PORT,
                "protocol": "tcp",
                "parameters": {"templates": ["/tmp/anything.yaml"]},
            },
        )
        assert arbitrary_template.status_code == 422
        assert arbitrary_template.json()["code"] == "invalid_parameters"

        submitted = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "nuclei",
                "target": "127.0.0.1",
                "port": TARGET_PORT,
                "protocol": "tcp",
            },
        )
        assert submitted.status_code == 202
        job = submitted.json()
        assert job["status"] == "pending_approval"
        assert job["requires_approval"] is True
        assert job["risk_tier"] == 3
        assert worker.run_once() is False

        pending = client.get(
            f"/api/approvals?project_id={project_id}&status=pending"
        ).json()
        assert len(pending) == 1
        approved = client.post(
            f"/api/approvals/{pending[0]['id']}/approve",
            json={"reason": "approved safe nuclei scan"},
            headers={"X-Actor-Id": "reviewer1"},
        )
        assert approved.status_code == 200
        assert worker.run_once() is True

        finished = client.get(f"/api/jobs/{job['id']}").json()
        assert finished["status"] == "succeeded"
        summary = finished["result_summary"]["summary"]
        assert "v3.1.0" in summary["tool_version"]
        assert summary["findings_count"] == 2
        assert summary["jsonl_entries"] == 3
        assert len(summary["skipped_out_of_scope"]) == 1
        assert summary["template_count"] >= 3
        assert summary["selected_templates"] == []
        assert summary["filters"] == {"templates": [], "tags": [], "severity": []}
        command = summary["command"]
        assert "-no-interactsh" in command
        assert "-duc" in command
        assert "-t" in command
        assert str(summary["templates_dir"]) in command
        assert summary["rate_limit"] == 5
        assert summary["concurrency"] == 2

        evidence = finished["evidence"][0]
        assert evidence["kind"] == "nuclei_jsonl"
        assert evidence["filename"] == "nuclei.jsonl"
        artifact = test_settings.app.data_dir / evidence["artifact_path"]
        raw = artifact.read_bytes()
        assert b"safe-server-disclosure" in raw
        assert hashlib.sha256(raw).hexdigest() == evidence["sha256"]
        assert len(finished["result_summary"]["finding_ids"]) == 2

        findings = client.get(f"/api/projects/{project_id}/findings").json()
        assert len(findings) == 2
        by_title = {finding["title"]: finding for finding in findings}
        disclosure = by_title["Server Header Disclosure"]
        assert disclosure["severity"] == "info"
        assert disclosure["cwe"] == "CWE-200"
        assert disclosure["cve_refs"] == ["CVE-2025-1234"]
        assert disclosure["cvss_score"] == 5.3
        assert disclosure["asset_identifier"] == "127.0.0.1"
        assert disclosure["port"] == TARGET_PORT
        assert disclosure["protocol"] == "tcp"
        assert disclosure["source"] == "live"
        assert disclosure["source_name"] == "nuclei"
        assert disclosure["validation_status"] == "unverified"
        assert evidence["id"] in disclosure["evidence_ids"]
        assert disclosure["details"]["template_id"] == "safe-server-disclosure"
        assert by_title["Missing Content-Security-Policy Header"]["severity"] == "low"

        audit = client.get(f"/api/projects/{project_id}/audit").json()
        actions = [event["action"] for event in audit]
        assert "approval.requested" in actions
        assert "approval.approved" in actions
        assert "finding.created" in actions
        assert "job.succeeded" in actions


def test_nuclei_missing_template_allowlist_fails_closed(
    tmp_path: Path, settings: Settings
) -> None:
    script = _fake_nuclei(tmp_path, TARGET_PORT)
    test_settings = _settings_with_tools(
        settings,
        nuclei_path=str(script),
        nuclei_expected_version="v3.1.0",
        nuclei_templates_dir=str(tmp_path / "missing-templates"),
    )
    with _client_worker(test_settings) as (client, worker):
        project_id = _setup_project(client, methods=["nuclei"])
        submitted = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "nuclei",
                "target": "127.0.0.1",
                "port": TARGET_PORT,
                "protocol": "tcp",
            },
        )
        assert submitted.status_code == 202
        pending = client.get(
            f"/api/approvals?project_id={project_id}&status=pending"
        ).json()
        assert (
            client.post(
                f"/api/approvals/{pending[0]['id']}/approve", json={"reason": "ok"}
            ).status_code
            == 200
        )
        assert worker.run_once() is True
        job = client.get(f"/api/jobs/{submitted.json()['id']}").json()
        assert job["status"] == "failed"
        assert "templates directory not found" in job["error"]
        assert client.get(f"/api/projects/{project_id}/findings").json() == []
        assert client.get(f"/api/projects/{project_id}/evidence").json() == []


def test_nuclei_template_tags_severity_filters_and_unknown_id(
    tmp_path: Path, settings: Settings
) -> None:
    script = _fake_nuclei(tmp_path, TARGET_PORT)
    test_settings = _settings_with_tools(
        settings,
        nuclei_path=str(script),
        nuclei_expected_version="v3.1.0",
    )
    with _client_worker(test_settings) as (client, worker):
        project_id = _setup_project(client, methods=["nuclei"])
        for invalid_parameters in (
            {"templates": ["/tmp/anything.yaml"]},
            {"tags": ["bad tag"]},
            {"severity": ["urgent"]},
            {"unexpected": True},
        ):
            invalid = client.post(
                f"/api/projects/{project_id}/jobs",
                json={
                    "method": "nuclei",
                    "target": "127.0.0.1",
                    "port": TARGET_PORT,
                    "protocol": "tcp",
                    "parameters": invalid_parameters,
                },
            )
            assert invalid.status_code == 422
            assert invalid.json()["code"] == "invalid_parameters"

        submitted = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "nuclei",
                "target": "127.0.0.1",
                "port": TARGET_PORT,
                "protocol": "tcp",
                "parameters": {
                    "templates": ["safe-server-disclosure"],
                    "tags": ["headers"],
                    "severity": ["info"],
                },
            },
        )
        assert submitted.status_code == 202
        job = submitted.json()
        pending = client.get(
            f"/api/approvals?project_id={project_id}&status=pending"
        ).json()
        assert len(pending) == 1
        assert (
            client.post(
                f"/api/approvals/{pending[0]['id']}/approve",
                json={"reason": "approved filtered nuclei scan"},
            ).status_code
            == 200
        )
        assert worker.run_once() is True
        finished = client.get(f"/api/jobs/{job['id']}").json()
        assert finished["status"] == "succeeded"
        summary = finished["result_summary"]["summary"]
        assert summary["selected_templates"] == [
            "safe/safe-server-disclosure.yaml"
        ]
        assert summary["filters"] == {
            "templates": ["safe-server-disclosure"],
            "tags": ["headers"],
            "severity": ["info"],
        }
        command = summary["command"]
        assert command.count("-t") == 1
        assert command[command.index("-t") + 1].endswith("safe-server-disclosure.yaml")
        assert command[command.index("-tags") + 1] == "headers"
        assert command[command.index("-severity") + 1] == "info"

        unknown = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "nuclei",
                "target": "127.0.0.1",
                "port": TARGET_PORT,
                "protocol": "tcp",
                "parameters": {"templates": ["does-not-exist"]},
            },
        )
        assert unknown.status_code == 202
        pending = client.get(
            f"/api/approvals?project_id={project_id}&status=pending"
        ).json()
        assert len(pending) == 1
        assert (
            client.post(
                f"/api/approvals/{pending[0]['id']}/approve",
                json={"reason": "test unknown template failure"},
            ).status_code
            == 200
        )
        assert worker.run_once() is True
        failed = client.get(f"/api/jobs/{unknown.json()['id']}").json()
        assert failed["status"] == "failed"
        assert "Unknown Nuclei template id(s)" in failed["error"]


def test_nuclei_template_catalog_api(client: TestClient) -> None:
    response = client.get("/api/nuclei/templates")
    assert response.status_code == 200
    catalog = response.json()
    assert catalog["count"] >= 3
    assert catalog["templates_dir"].endswith("nuclei-templates")
    by_id = {item["id"]: item for item in catalog["templates"]}
    assert "safe-server-disclosure" in by_id
    disclosure = by_id["safe-server-disclosure"]
    assert disclosure["name"] == "Server Header Disclosure"
    assert disclosure["severity"] == "info"
    assert "headers" in disclosure["tags"]
    assert disclosure["path"] == "safe/safe-server-disclosure.yaml"
    assert "Server or X-Powered-By" in disclosure["description"]

    filtered = client.get(
        "/api/nuclei/templates",
        params={"tag": "headers", "severity": "info"},
    )
    assert filtered.status_code == 200
    filtered_ids = [item["id"] for item in filtered.json()["templates"]]
    assert filtered_ids == ["safe-server-disclosure"]

    searched = client.get("/api/nuclei/templates", params={"q": "robots"})
    assert searched.status_code == 200
    assert [item["id"] for item in searched.json()["templates"]] == ["safe-robots-txt"]


def test_ui_nuclei_template_filters(client: TestClient) -> None:
    project_id = _setup_project(client, methods=["nuclei"])
    page = client.get(f"/projects/{project_id}")
    assert page.status_code == 200
    assert 'name="nuclei_templates"' in page.text
    assert 'value="safe-server-disclosure"' in page.text
    assert 'name="nuclei_tags"' in page.text
    assert 'name="nuclei_severity"' in page.text
    assert "Nuclei template filters" in page.text

    submitted = client.post(
        f"/ui/projects/{project_id}/jobs",
        data={
            "method": "nuclei",
            "target": "127.0.0.1",
            "port": str(TARGET_PORT),
            "protocol": "tcp",
            "nuclei_templates": ["safe-server-disclosure"],
            "nuclei_tags": ["headers"],
            "nuclei_severity": ["info"],
        },
        follow_redirects=False,
    )
    assert submitted.status_code == 303
    jobs = client.get(f"/api/projects/{project_id}/jobs").json()
    assert len(jobs) == 1
    job = jobs[0]
    assert job["status"] == "pending_approval"
    assert job["parameters"] == {
        "templates": ["safe-server-disclosure"],
        "tags": ["headers"],
        "severity": ["info"],
    }

    conflict = client.post(
        f"/ui/projects/{project_id}/jobs",
        data={
            "method": "nuclei",
            "target": "127.0.0.1",
            "port": str(TARGET_PORT),
            "protocol": "tcp",
            "parameters": '{"tags": ["headers"]}',
            "nuclei_tags": ["headers"],
        },
        follow_redirects=False,
    )
    assert conflict.status_code == 422
    assert "not both" in conflict.text
