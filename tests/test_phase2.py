from __future__ import annotations

import hashlib
import shutil
import socket
import ssl
import subprocess
import threading
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from broski.api.app import create_app
from broski.core.config import Settings, ToolSettings
from broski.db.session import create_db_engine, create_session_factory, init_db
from broski.tools.worker import JobWorker

Route = tuple[int, dict[str, str], bytes]

AUTH_BASE: dict[str, Any] = {
    "authorizer": "Jane Doe",
    "approval_reference": "ENG-200",
    "valid_from": "2020-01-01T00:00:00Z",
    "valid_until": "2030-01-01T00:00:00Z",
    "authorized_targets": ["127.0.0.1/32"],
    "allowed_methods": ["http_get"],
}

LAB_ROUTES: dict[str, Route] = {
    "/": (200, {"Content-Type": "text/plain", "Server": "LabServer/1.0"}, b"hello from lab"),
    "/ok": (200, {"Content-Type": "text/plain"}, b"ok"),
    "/robots.txt": (200, {"Content-Type": "text/plain"}, b"User-agent: *\n"),
    "/admin": (403, {"Content-Type": "text/plain"}, b"forbidden"),
    "/cookies": (
        200,
        {
            "Content-Type": "text/plain",
            "Server": "LabServer/1.0",
            "Set-Cookie": "session=abc; Path=/",
        },
        b"cookies",
    ),
    "/redirect-out": (302, {"Location": "http://10.255.255.1/secret"}, b""),
    "/redirect-ok": (302, {"Location": "/ok"}, b""),
}


@contextmanager
def http_lab(routes: dict[str, Route]) -> Iterator[tuple[str, int]]:
    class Handler(BaseHTTPRequestHandler):
        def version_string(self) -> str:
            return "LabServer/1.0"

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            route = routes.get(path)
            if route is None:
                body = b"not found"
                self.send_response(404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            status_code, headers, body = route
            self.send_response(status_code)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "127.0.0.1", int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@contextmanager
def tls_lab(tmp_path: Path) -> Iterator[tuple[str, int]]:
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
        ],
        check=True,
        capture_output=True,
        timeout=30,
    )
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5)
    port = int(listener.getsockname()[1])

    def serve() -> None:
        try:
            connection, _ = listener.accept()
            try:
                with (
                    server_context.wrap_socket(connection, server_side=True) as tls_connection,
                    suppress(OSError),
                ):
                    tls_connection.sendall(b"ok")
            finally:
                connection.close()
        except (OSError, ssl.SSLError):
            pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield "127.0.0.1", port
    finally:
        listener.close()
        thread.join(timeout=2)


def _setup_project(
    client: TestClient,
    *,
    methods: list[str] | None = None,
    targets: list[str] | None = None,
    rules: list[dict[str, Any]] | None = None,
    restrictions: dict[str, Any] | None = None,
) -> str:
    project = client.post(
        "/api/projects",
        json={"name": "Phase 2 Lab", "restrictions": restrictions or {}},
    )
    assert project.status_code == 201
    project_id: str = project.json()["id"]
    auth_response = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            **AUTH_BASE,
            "allowed_methods": methods or AUTH_BASE["allowed_methods"],
            "authorized_targets": targets or AUTH_BASE["authorized_targets"],
        },
    )
    assert auth_response.status_code == 200
    default_rules = [
        {
            "action": "allow",
            "target_type": "cidr",
            "target_value": "127.0.0.1/32",
            "protocols": ["tcp"],
        }
    ]
    for rule in rules if rules is not None else default_rules:
        response = client.post(
            f"/api/projects/{project_id}/scope-rules",
            json={**rule, "confirm": True},
        )
        assert response.status_code == 201
    return project_id


def _fake_nmap(tmp_path: Path) -> Path:
    xml = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="TestHTTP" version="1.2"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="closed"/>
        <service name="ssh"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""
    script = tmp_path / "fake_nmap"
    script.write_text(f"#!/bin/sh\ncat <<'EOF'\n{xml}\nEOF\n", encoding="utf-8")
    script.chmod(0o755)
    return script


def test_submit_policy_denied_and_prohibited_are_audited(client: TestClient) -> None:
    project_id = _setup_project(client)

    denied = client.post(
        f"/api/projects/{project_id}/jobs",
        json={"method": "http_get", "target": "10.9.9.9", "port": 80, "protocol": "tcp"},
    )
    assert denied.status_code == 403
    assert denied.json()["code"] == "policy_denied"
    assert denied.json()["details"]["code"] == "target_outside_authorization"

    prohibited = client.post(
        f"/api/projects/{project_id}/jobs",
        json={"method": "run_command", "target": "127.0.0.1", "port": 80, "protocol": "tcp"},
    )
    assert prohibited.status_code == 403
    assert prohibited.json()["details"]["code"] == "prohibited_method"

    bad_parameters = client.post(
        f"/api/projects/{project_id}/jobs",
        json={
            "method": "http_get",
            "target": "127.0.0.1",
            "port": 80,
            "protocol": "tcp",
            "parameters": {"unexpected": True},
        },
    )
    assert bad_parameters.status_code == 422
    assert bad_parameters.json()["code"] == "invalid_parameters"

    assert client.get(f"/api/projects/{project_id}/jobs").json() == []
    audit = client.get(f"/api/projects/{project_id}/audit").json()
    denied_events = [event for event in audit if event["action"] == "tool.request_denied"]
    assert {event["details"]["code"] for event in denied_events} == {
        "target_outside_authorization",
        "prohibited_method",
    }
    assert any(event["action"] == "tool.request_rejected" for event in audit)


def test_http_get_job_creates_evidence_inventory_and_audit(
    client: TestClient, worker: JobWorker, settings: Settings
) -> None:
    with http_lab(LAB_ROUTES) as (host, port):
        project_id = _setup_project(
            client,
            methods=["http_get"],
            rules=[
                {
                    "action": "allow",
                    "target_type": "cidr",
                    "target_value": "127.0.0.1/32",
                    "ports": [port],
                    "protocols": ["tcp"],
                    "methods": ["http_get"],
                }
            ],
        )
        submitted = client.post(
            f"/api/projects/{project_id}/jobs",
            json={"method": "http_get", "target": host, "port": port, "protocol": "tcp"},
            headers={"X-Actor-Id": "tester1"},
        )
        assert submitted.status_code == 202
        job = submitted.json()
        assert job["status"] == "queued"
        assert job["risk_tier"] == 1
        assert job["requires_approval"] is False

        assert worker.run_once() is True
        finished = client.get(f"/api/jobs/{job['id']}").json()
        assert finished["status"] == "succeeded"
        assert finished["error"] is None
        summary = finished["result_summary"]["summary"]
        assert summary["status_code"] == 200
        assert "hello from lab" in summary["body_preview"]
        assert "LabServer/1.0" in summary["headers"]["server"]

        assert len(finished["evidence"]) == 1
        evidence = finished["evidence"][0]
        assert evidence["kind"] == "http_response"
        assert evidence["filename"] == "http_get.json"
        artifact_path = settings.app.data_dir / evidence["artifact_path"]
        content = artifact_path.read_bytes()
        assert hashlib.sha256(content).hexdigest() == evidence["sha256"]

        assets = client.get(f"/api/projects/{project_id}/assets").json()
        assert len(assets) == 1
        assert assets[0]["identifier"] == host
        assert assets[0]["kind"] == "ip"

        services = client.get(f"/api/projects/{project_id}/services").json()
        assert len(services) == 1
        assert services[0]["port"] == port
        assert services[0]["protocol"] == "tcp"
        assert services[0]["name"] == "http"
        assert services[0]["product"] == "LabServer/1.0"

        evidence_list = client.get(f"/api/projects/{project_id}/evidence").json()
        assert len(evidence_list) == 1
        assert evidence_list[0]["sha256"] == evidence["sha256"]

        audit = client.get(f"/api/projects/{project_id}/audit").json()
        actions = [event["action"] for event in audit]
        assert "job.submitted" in actions
        assert "job.started" in actions
        assert "job.succeeded" in actions
        succeeded_event = next(event for event in audit if event["action"] == "job.succeeded")
        assert succeeded_event["details"]["evidence_sha256"] == evidence["sha256"]
        submitted_event = next(event for event in audit if event["action"] == "job.submitted")
        assert submitted_event["actor_id"] == "tester1"

        assert worker.run_once() is False


def test_redirect_escape_blocked_and_safe_redirect_followed(
    client: TestClient, worker: JobWorker
) -> None:
    with http_lab(LAB_ROUTES) as (_host, port):
        project_id = _setup_project(
            client,
            methods=["http_get"],
            rules=[
                {
                    "action": "allow",
                    "target_type": "cidr",
                    "target_value": "127.0.0.1/32",
                    "protocols": ["tcp"],
                }
            ],
        )
        escaped = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "http_get",
                "target": f"http://127.0.0.1:{port}/redirect-out",
                "protocol": "tcp",
            },
        )
        assert escaped.status_code == 202
        assert worker.run_once() is True
        escaped_job = client.get(f"/api/jobs/{escaped.json()['id']}").json()
        assert escaped_job["status"] == "succeeded"
        escaped_summary = escaped_job["result_summary"]["summary"]
        assert escaped_summary["blocked_redirect"]["code"] == "redirect_out_of_scope"
        assert escaped_summary["redirects"] == []
        assert escaped_summary["final_url"].endswith("/redirect-out")

        safe = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "http_get",
                "target": f"http://127.0.0.1:{port}/redirect-ok",
                "protocol": "tcp",
            },
        )
        assert safe.status_code == 202
        assert worker.run_once() is True
        safe_job = client.get(f"/api/jobs/{safe.json()['id']}").json()
        assert safe_job["status"] == "succeeded"
        safe_summary = safe_job["result_summary"]["summary"]
        assert safe_summary["status_code"] == 200
        assert safe_summary["final_url"].endswith("/ok")
        assert any(url.endswith("/ok") for url in safe_summary["redirects"])
        assert safe_summary["blocked_redirect"] is None


def test_vuln_scan_approval_approve_and_deny_flow(
    client: TestClient, worker: JobWorker
) -> None:
    with http_lab(LAB_ROUTES) as (_host, port):
        project_id = _setup_project(
            client,
            methods=["vuln_scan"],
            rules=[
                {
                    "action": "allow",
                    "target_type": "cidr",
                    "target_value": "127.0.0.1/32",
                    "protocols": ["tcp"],
                }
            ],
        )
        invalid_templates = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "vuln_scan",
                "target": f"http://127.0.0.1:{port}/cookies",
                "protocol": "tcp",
                "parameters": {"templates": ["exploit"]},
            },
        )
        assert invalid_templates.status_code == 422
        assert invalid_templates.json()["code"] == "invalid_parameters"

        submitted = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "vuln_scan",
                "target": f"http://127.0.0.1:{port}/cookies",
                "protocol": "tcp",
            },
        )
        assert submitted.status_code == 202
        job = submitted.json()
        assert job["status"] == "pending_approval"
        assert job["requires_approval"] is True
        assert job["risk_tier"] == 3
        assert len(job["approvals"]) == 1
        approval = job["approvals"][0]
        assert approval["status"] == "pending"

        assert worker.run_once() is False
        pending = client.get(f"/api/approvals?project_id={project_id}&status=pending").json()
        assert len(pending) == 1

        approved = client.post(
            f"/api/approvals/{approval['id']}/approve",
            json={"reason": "approved for lab"},
            headers={"X-Actor-Id": "reviewer1"},
        )
        assert approved.status_code == 200
        assert approved.json()["status"] == "approved"
        assert approved.json()["decided_by"] == "reviewer1"
        assert approved.json()["reason"] == "approved for lab"

        already_decided = client.post(f"/api/approvals/{approval['id']}/approve")
        assert already_decided.status_code == 409
        assert already_decided.json()["code"] == "approval_not_pending"

        assert worker.run_once() is True
        finished = client.get(f"/api/jobs/{job['id']}").json()
        assert finished["status"] == "succeeded"
        summary = finished["result_summary"]["summary"]
        templates_run = {finding["template"] for finding in summary["findings"]}
        assert {"security_headers", "server_disclosure", "cookie_flags"}.issubset(templates_run)
        assert finished["evidence"][0]["kind"] == "vuln_scan"

        audit = client.get(f"/api/projects/{project_id}/audit").json()
        actions = [event["action"] for event in audit]
        assert "approval.requested" in actions
        assert "approval.approved" in actions
        assert "job.queued" in actions
        assert "job.succeeded" in actions

        second = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "vuln_scan",
                "target": f"http://127.0.0.1:{port}/headers",
                "protocol": "tcp",
            },
        )
        assert second.status_code == 202
        second_job = second.json()
        second_approval_id = second_job["approvals"][0]["id"]
        denied = client.post(
            f"/api/approvals/{second_approval_id}/deny",
            json={"reason": "not needed"},
        )
        assert denied.status_code == 200
        assert denied.json()["status"] == "denied"
        denied_job = client.get(f"/api/jobs/{second_job['id']}").json()
        assert denied_job["status"] == "denied"
        assert "Approval denied: not needed" in denied_job["error"]
        assert worker.run_once() is False
        audit_after = client.get(f"/api/projects/{project_id}/audit").json()
        assert any(event["action"] == "approval.denied" for event in audit_after)


def test_nmap_adapter_with_fake_binary_records_services(
    tmp_path: Path, settings: Settings
) -> None:
    script = _fake_nmap(tmp_path)
    test_settings = settings.model_copy(update={"tools": ToolSettings(nmap_path=str(script))})
    engine = create_db_engine(test_settings)
    init_db(engine)
    factory = create_session_factory(engine)
    app = create_app(test_settings)
    worker = JobWorker(test_settings, factory)
    try:
        with TestClient(app) as client:
            project_id = _setup_project(
                client,
                methods=["nmap"],
                rules=[
                    {
                        "action": "allow",
                        "target_type": "cidr",
                        "target_value": "127.0.0.1/32",
                        "protocols": ["tcp"],
                    }
                ],
            )
            submitted = client.post(
                f"/api/projects/{project_id}/jobs",
                json={"method": "nmap", "target": "127.0.0.1", "protocol": "tcp"},
            )
            assert submitted.status_code == 202
            assert worker.run_once() is True
            job = client.get(f"/api/jobs/{submitted.json()['id']}").json()
            assert job["status"] == "succeeded"
            summary = job["result_summary"]["summary"]
            assert len(summary["open_ports"]) == 2
            assert summary["command"][0] == str(script)
            assert "-sT" in summary["command"]

            services = client.get(f"/api/projects/{project_id}/services").json()
            by_port = {service["port"]: service for service in services}
            assert set(by_port) == {80, 443}
            assert by_port[80]["name"] == "http"
            assert by_port[80]["product"] == "TestHTTP"
            assert by_port[80]["version"] == "1.2"
            assert by_port[443]["name"] == "https"

            assets = client.get(f"/api/projects/{project_id}/assets").json()
            assert len(assets) == 1
            assert assets[0]["identifier"] == "127.0.0.1"

            evidence = client.get(f"/api/projects/{project_id}/evidence").json()
            assert len(evidence) == 1
            assert evidence[0]["kind"] == "nmap_xml"
            assert evidence[0]["filename"] == "nmap.xml"
            raw_path = test_settings.app.data_dir / evidence[0]["artifact_path"]
            raw_content = raw_path.read_bytes()
            assert b"<nmaprun>" in raw_content
            assert hashlib.sha256(raw_content).hexdigest() == evidence[0]["sha256"]
    finally:
        engine.dispose()


def test_adapter_failure_marks_job_failed(tmp_path: Path, settings: Settings) -> None:
    missing_binary = tmp_path / "missing_nmap"
    test_settings = settings.model_copy(
        update={"tools": ToolSettings(nmap_path=str(missing_binary))}
    )
    engine = create_db_engine(test_settings)
    init_db(engine)
    factory = create_session_factory(engine)
    app = create_app(test_settings)
    worker = JobWorker(test_settings, factory)
    try:
        with TestClient(app) as client:
            project_id = _setup_project(
                client,
                methods=["nmap"],
                rules=[
                    {
                        "action": "allow",
                        "target_type": "cidr",
                        "target_value": "127.0.0.1/32",
                        "protocols": ["tcp"],
                    }
                ],
            )
            submitted = client.post(
                f"/api/projects/{project_id}/jobs",
                json={"method": "nmap", "target": "127.0.0.1", "protocol": "tcp"},
            )
            assert submitted.status_code == 202
            assert worker.run_once() is True
            job = client.get(f"/api/jobs/{submitted.json()['id']}").json()
            assert job["status"] == "failed"
            assert "Executable not found" in job["error"]
            assert job["evidence"] == []
            audit = client.get(f"/api/projects/{project_id}/audit").json()
            assert any(event["action"] == "job.failed" for event in audit)
    finally:
        engine.dispose()


def test_dir_enum_and_dns_lookup_jobs(client: TestClient, worker: JobWorker) -> None:
    with http_lab(LAB_ROUTES) as (host, port):
        project_id = _setup_project(
            client,
            methods=["dir_enum", "dns_lookup"],
            rules=[
                {
                    "action": "allow",
                    "target_type": "cidr",
                    "target_value": "127.0.0.1/32",
                    "protocols": ["tcp", "udp"],
                }
            ],
        )
        dir_job = client.post(
            f"/api/projects/{project_id}/jobs",
            json={"method": "dir_enum", "target": host, "port": port, "protocol": "tcp"},
        )
        assert dir_job.status_code == 202
        assert worker.run_once() is True
        dir_result = client.get(f"/api/jobs/{dir_job.json()['id']}").json()
        assert dir_result["status"] == "succeeded"
        summary = dir_result["result_summary"]["summary"]
        discovered_paths = {item["path"] for item in summary["discovered"]}
        assert "/robots.txt" in discovered_paths
        assert "/admin" in discovered_paths
        assert "/login" not in discovered_paths
        assert dir_result["evidence"][0]["kind"] == "dir_enum"

        dns_job = client.post(
            f"/api/projects/{project_id}/jobs",
            json={"method": "dns_lookup", "target": host, "protocol": "udp"},
        )
        assert dns_job.status_code == 202
        assert worker.run_once() is True
        dns_result = client.get(f"/api/jobs/{dns_job.json()['id']}").json()
        assert dns_result["status"] == "succeeded"
        assert dns_result["result_summary"]["summary"]["addresses"] == ["127.0.0.1"]
        assert dns_result["evidence"][0]["kind"] == "dns_lookup"


def test_worker_policy_recheck_denies_job_after_scope_change(
    client: TestClient, worker: JobWorker
) -> None:
    with http_lab(LAB_ROUTES) as (host, port):
        project_id = _setup_project(
            client,
            methods=["http_get"],
            rules=[
                {
                    "action": "allow",
                    "target_type": "cidr",
                    "target_value": "127.0.0.1/32",
                    "protocols": ["tcp"],
                }
            ],
        )
        submitted = client.post(
            f"/api/projects/{project_id}/jobs",
            json={"method": "http_get", "target": host, "port": port, "protocol": "tcp"},
        )
        assert submitted.status_code == 202
        job_id = submitted.json()["id"]

        project = client.get(f"/api/projects/{project_id}").json()
        rule_id = project["scope_rules"][0]["id"]
        deleted = client.delete(
            f"/api/projects/{project_id}/scope-rules/{rule_id}?confirm=true"
        )
        assert deleted.status_code == 204

        assert worker.run_once() is True
        job = client.get(f"/api/jobs/{job_id}").json()
        assert job["status"] == "denied"
        assert "Execution policy recheck denied" in job["error"]
        assert "target_special_not_explicitly_scoped" in job["error"]
        assert client.get(f"/api/projects/{project_id}/evidence").json() == []
        audit = client.get(f"/api/projects/{project_id}/audit").json()
        assert any(event["action"] == "job.policy_recheck_denied" for event in audit)


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl is required")
def test_tls_check_against_local_tls_server(
    client: TestClient, worker: JobWorker, tmp_path: Path
) -> None:
    with tls_lab(tmp_path) as (host, port):
        project_id = _setup_project(
            client,
            methods=["tls_check"],
            rules=[
                {
                    "action": "allow",
                    "target_type": "cidr",
                    "target_value": "127.0.0.1/32",
                    "ports": [port],
                    "protocols": ["tcp"],
                }
            ],
        )
        submitted = client.post(
            f"/api/projects/{project_id}/jobs",
            json={"method": "tls_check", "target": host, "port": port, "protocol": "tcp"},
        )
        assert submitted.status_code == 202
        assert worker.run_once() is True
        job = client.get(f"/api/jobs/{submitted.json()['id']}").json()
        assert job["status"] == "succeeded"
        summary = job["result_summary"]["summary"]
        assert summary["tls_version"]
        assert len(summary["certificate_sha256"]) == 64
        assert job["evidence"][0]["kind"] == "tls_check"
        services = client.get(f"/api/projects/{project_id}/services").json()
        assert len(services) == 1
        assert services[0]["port"] == port
