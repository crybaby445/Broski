from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from typing import Any

from fastapi.testclient import TestClient

from broski.tools.worker import JobWorker

FIXTURES = Path(__file__).resolve().parent / "fixtures"

AUTH_PAYLOAD: dict[str, Any] = {
    "authorizer": "Jane Doe",
    "approval_reference": "ENG-400",
    "valid_from": "2020-01-01T00:00:00Z",
    "valid_until": "2030-01-01T00:00:00Z",
    "authorized_targets": [
        "127.0.0.1/32",
        "10.10.10.0/24",
        "app.example.com",
        "*.example.com",
    ],
    "allowed_methods": ["http_get", "vuln_scan"],
}


@contextmanager
def lab_server() -> Iterator[tuple[str, int]]:
    class Handler(BaseHTTPRequestHandler):
        def version_string(self) -> str:
            return "Phase4Lab/1.0"

        def do_GET(self) -> None:
            body = b"ok from phase 4 lab"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "127.0.0.1", int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _create_project(client: TestClient, name: str = "Phase 4 Lab") -> str:
    response = client.post(
        "/api/projects", json={"name": name, "client": "Acme"}
    )
    assert response.status_code == 201
    project_id: str = response.json()["id"]
    return project_id


def _configure_scope(
    client: TestClient,
    project_id: str,
    *,
    methods: list[str] | None = None,
    rules: list[dict[str, Any]] | None = None,
) -> None:
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={**AUTH_PAYLOAD, "allowed_methods": methods or AUTH_PAYLOAD["allowed_methods"]},
    )
    assert auth.status_code == 200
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


def _ingest_fixture(client: TestClient, project_id: str) -> dict[str, Any]:
    report_bytes = (FIXTURES / "phase3_report.csv").read_bytes()
    response = client.post(
        f"/api/projects/{project_id}/ingest",
        files={"file": ("phase3_report.csv", report_bytes, "text/csv")},
        headers={"X-Actor-Id": "analyst1"},
    )
    assert response.status_code == 200
    data: dict[str, Any] = response.json()
    return data


def test_report_generation_all_types_and_export(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    project_id = _create_project(client)
    _configure_scope(client, project_id)
    ingested = _ingest_fixture(client, project_id)
    findings = client.get(f"/api/projects/{project_id}/findings").json()
    sql_injection = next(
        finding for finding in findings if finding["title"] == "SQL Injection in login"
    )
    assert sql_injection["validation_status"] == "needs_review"

    report_ids: list[str] = []
    contents: dict[str, str] = {}
    for report_type in (
        "technical",
        "executive",
        "attack_surface",
        "risk",
        "remediation",
    ):
        created = client.post(
            f"/api/projects/{project_id}/reports",
            json={"report_type": report_type},
            headers={"X-Actor-Id": "report-bot"},
        )
        assert created.status_code == 201
        report = created.json()
        report_ids.append(report["id"])
        contents[report_type] = report["markdown_content"]
        assert report["status"] == "draft"
        assert report["report_type"] == report_type
        assert "Phase 4 Lab" in report["title"]
        assert report["generated_by"] == "report-bot"
        assert report["flagged_finding_ids"] == [sql_injection["id"]]
        assert "Validation warning" in report["markdown_content"]
        if report_type == "attack_surface":
            assert "10.10.10.5" in report["markdown_content"]
        else:
            assert "SQL Injection in login" in report["markdown_content"]
        assert report["structured_data"]["counts"]["findings"] == 4
        assert sum(report["structured_data"]["priority_counts"].values()) == 4
        assert report["structured_data"]["flagged_finding_ids"] == [
            sql_injection["id"]
        ]

    technical = contents["technical"]
    assert "CWE-89" in technical
    assert "CVE-2024-12345" in technical
    assert "Evidence index" in technical
    assert "Remediation:" in technical
    assert "Computed priority" in technical

    executive = contents["executive"]
    assert "## Executive summary" in executive
    assert "## Top findings" in executive
    assert "## Recommendations" in executive
    assert "| Priority | Findings |" in executive

    attack_surface = contents["attack_surface"]
    assert "## Assets and services" in attack_surface
    assert "## Findings by asset" in attack_surface
    assert "## Information gaps" in attack_surface
    assert "10.10.10.5" in attack_surface
    assert "app.example.com" in attack_surface

    risk_content = contents["risk"]
    assert "## Risk posture" in risk_content
    assert "## Risk assessments" in risk_content
    assert "SQL Injection in login" in risk_content
    assert "high" in risk_content

    remediation = contents["remediation"]
    assert "## Remediation plan" in remediation
    assert "Use parameterized queries" in remediation
    assert "Output encoding" in remediation or "output encoding" in remediation

    listed = client.get(f"/api/projects/{project_id}/reports").json()
    assert {report["id"] for report in listed} == set(report_ids)
    fetched = client.get(f"/api/reports/{report_ids[0]}")
    assert fetched.status_code == 200
    assert fetched.json()["markdown_content"] == contents["technical"]

    export_md = client.get(f"/api/reports/{report_ids[0]}/export")
    assert export_md.status_code == 200
    assert export_md.headers["content-type"].startswith("text/markdown")
    assert export_md.text == contents["technical"]
    export_html = client.get(f"/api/reports/{report_ids[0]}/export?format=html")
    assert export_html.status_code == 200
    assert export_html.headers["content-type"].startswith("text/html")
    assert "<h1>" in export_html.text
    assert "<table>" in export_html.text
    assert "SQL Injection in login" in export_html.text

    audit = client.get(f"/api/projects/{project_id}/audit").json()
    assert sum(1 for event in audit if event["action"] == "report.generated") == 5
    assert ingested["finding_ids"]


def test_report_approval_and_publish_workflow(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    project_id = _create_project(client)
    _configure_scope(client, project_id)
    _ingest_fixture(client, project_id)
    findings = client.get(f"/api/projects/{project_id}/findings").json()
    sql_injection = next(
        finding for finding in findings if finding["title"] == "SQL Injection in login"
    )

    created = client.post(
        f"/api/projects/{project_id}/reports",
        json={"report_type": "technical"},
    )
    assert created.status_code == 201
    report_id = created.json()["id"]

    publish_draft = client.post(
        f"/api/reports/{report_id}/publish",
        json={"confirm": True, "acknowledge_unverified": True},
    )
    assert publish_draft.status_code == 409
    assert publish_draft.json()["code"] == "report_not_approved"

    approve_no_confirm = client.post(
        f"/api/reports/{report_id}/approve", json={"note": "looks good"}
    )
    assert approve_no_confirm.status_code == 400
    assert approve_no_confirm.json()["code"] == "confirmation_required"

    approved = client.post(
        f"/api/reports/{report_id}/approve",
        json={"confirm": True, "note": "approved for lab"},
        headers={"X-Actor-Id": "reviewer1"},
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "approved"
    assert approved.json()["approved_by"] == "reviewer1"
    assert approved.json()["approved_at"] is not None
    assert approved.json()["approval_note"] == "approved for lab"

    approve_again = client.post(
        f"/api/reports/{report_id}/approve", json={"confirm": True}
    )
    assert approve_again.status_code == 409
    assert approve_again.json()["code"] == "report_not_draft"

    publish_no_confirm = client.post(
        f"/api/reports/{report_id}/publish",
        json={"acknowledge_unverified": True},
    )
    assert publish_no_confirm.status_code == 400
    assert publish_no_confirm.json()["code"] == "confirmation_required"

    publish_no_ack = client.post(
        f"/api/reports/{report_id}/publish", json={"confirm": True}
    )
    assert publish_no_ack.status_code == 409
    assert publish_no_ack.json()["code"] == "unverified_findings_acknowledgement_required"
    assert sql_injection["id"] in publish_no_ack.json()["details"]["flagged_finding_ids"]

    published = client.post(
        f"/api/reports/{report_id}/publish",
        json={"confirm": True, "acknowledge_unverified": True},
        headers={"X-Actor-Id": "reviewer1"},
    )
    assert published.status_code == 200
    assert published.json()["status"] == "published"
    assert published.json()["published_by"] == "reviewer1"
    assert published.json()["published_at"] is not None

    publish_again = client.post(
        f"/api/reports/{report_id}/publish", json={"confirm": True}
    )
    assert publish_again.status_code == 409

    validated = client.post(
        f"/api/findings/{sql_injection['id']}/validation",
        json={"validation_status": "verified", "note": "manually confirmed"},
        headers={"X-Actor-Id": "reviewer1"},
    )
    assert validated.status_code == 200
    clean_report = client.post(
        f"/api/projects/{project_id}/reports", json={"report_type": "technical"}
    )
    assert clean_report.status_code == 201
    assert clean_report.json()["flagged_finding_ids"] == []
    clean_id = clean_report.json()["id"]
    assert (
        client.post(
            f"/api/reports/{clean_id}/approve", json={"confirm": True}
        ).status_code
        == 200
    )
    clean_published = client.post(
        f"/api/reports/{clean_id}/publish", json={"confirm": True}
    )
    assert clean_published.status_code == 200
    assert clean_published.json()["status"] == "published"

    audit = client.get(f"/api/projects/{project_id}/audit").json()
    actions = [event["action"] for event in audit]
    assert "report.generated" in actions
    assert "report.approved" in actions
    assert "report.published" in actions


def test_dashboard_sections_and_report_ui_flow(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    project_id = _create_project(client)
    _configure_scope(client, project_id)
    _ingest_fixture(client, project_id)

    detail = client.get(f"/projects/{project_id}")
    assert detail.status_code == 200
    for text in (
        "Assets and services",
        "Report ingestion",
        "Jobs and approvals",
        "Findings",
        "Evidence",
        "Risk overview",
        "Reports",
        "SQL Injection in login",
        "needs_review",
    ):
        assert text in detail.text

    generated = client.post(
        f"/ui/projects/{project_id}/reports",
        data={"report_type": "technical"},
        follow_redirects=False,
    )
    assert generated.status_code == 303
    report_location = generated.headers["location"]
    report_id = report_location.rsplit("/", 1)[-1]
    report_page = client.get(report_location)
    assert report_page.status_code == 200
    assert "Approve report" in report_page.text
    assert "SQL Injection in login" in report_page.text
    assert "report-body" in report_page.text

    approve_no_confirm = client.post(
        f"/ui/reports/{report_id}/approve",
        data={"note": "looks good"},
        follow_redirects=False,
    )
    assert approve_no_confirm.status_code == 400
    assert "Explicit confirmation required" in approve_no_confirm.text

    approved = client.post(
        f"/ui/reports/{report_id}/approve",
        data={"note": "approved via UI", "confirm": "true"},
        follow_redirects=False,
    )
    assert approved.status_code == 303
    report_page = client.get(report_location)
    assert "Publish report" in report_page.text
    assert "flagged finding" in report_page.text

    publish_no_ack = client.post(
        f"/ui/reports/{report_id}/publish",
        data={"confirm": "true"},
        follow_redirects=False,
    )
    assert publish_no_ack.status_code == 409
    assert "acknowledge_unverified" in publish_no_ack.text

    published = client.post(
        f"/ui/reports/{report_id}/publish",
        data={"confirm": "true", "acknowledge_unverified": "true"},
        follow_redirects=False,
    )
    assert published.status_code == 303
    report_page = client.get(report_location)
    assert "published" in report_page.text.lower()
    assert "Published by" in report_page.text

    download = client.get(f"/reports/{report_id}/download")
    assert download.status_code == 200
    assert download.headers["content-type"].startswith("text/markdown")
    assert "SQL Injection in login" in download.text


def test_ui_job_submission_and_approval_forms(
    client: TestClient, worker: JobWorker
) -> None:
    with lab_server() as (host, port):
        project_id = _create_project(client)
        _configure_scope(client, project_id, methods=["vuln_scan"])
        submitted = client.post(
            f"/ui/projects/{project_id}/jobs",
            data={
                "method": "vuln_scan",
                "target": f"http://{host}:{port}/",
                "protocol": "tcp",
            },
            follow_redirects=False,
        )
        assert submitted.status_code == 303
        detail = client.get(f"/projects/{project_id}")
        assert "pending_approval" in detail.text
        assert "Approve" in detail.text

        pending = client.get(
            f"/api/approvals?project_id={project_id}&status=pending"
        ).json()
        assert len(pending) == 1
        approval_id = pending[0]["id"]
        approved = client.post(
            f"/ui/approvals/{approval_id}/approve",
            data={"reason": "lab approval"},
            follow_redirects=False,
        )
        assert approved.status_code == 303
        assert worker.run_once() is True
        detail = client.get(f"/projects/{project_id}")
        assert "succeeded" in detail.text
        assert "vuln_scan" in detail.text


def test_end_to_end_live_recon_ingest_and_published_report(
    client: TestClient, worker: JobWorker, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with lab_server() as (host, port):
        project_id = _create_project(client, name="E2E Lab")
        _configure_scope(client, project_id, methods=["http_get"])
        submitted = client.post(
            f"/api/projects/{project_id}/jobs",
            json={
                "method": "http_get",
                "target": host,
                "port": port,
                "protocol": "tcp",
            },
        )
        assert submitted.status_code == 202
        assert worker.run_once() is True
        job = client.get(f"/api/jobs/{submitted.json()['id']}").json()
        assert job["status"] == "succeeded"
        assets = client.get(f"/api/projects/{project_id}/assets").json()
        assert any(asset["identifier"] == host for asset in assets)
        services = client.get(f"/api/projects/{project_id}/services").json()
        assert any(service["port"] == port for service in services)

        _ingest_fixture(client, project_id)
        generated = client.post(
            f"/api/projects/{project_id}/reports",
            json={"report_type": "technical"},
            headers={"X-Actor-Id": "operator1"},
        )
        assert generated.status_code == 201
        report = generated.json()
        report_id = report["id"]
        assert "E2E Lab" in report["markdown_content"]
        assert host in report["markdown_content"]
        assert "SQL Injection in login" in report["markdown_content"]
        assert "http_get" in report["markdown_content"]
        assert report["structured_data"]["counts"]["assets"] >= 1

        approved = client.post(
            f"/api/reports/{report_id}/approve",
            json={"confirm": True, "note": "final review"},
            headers={"X-Actor-Id": "reviewer2"},
        )
        assert approved.status_code == 200
        published = client.post(
            f"/api/reports/{report_id}/publish",
            json={"confirm": True, "acknowledge_unverified": True},
            headers={"X-Actor-Id": "reviewer2"},
        )
        assert published.status_code == 200
        assert published.json()["status"] == "published"
        export = client.get(f"/api/reports/{report_id}/export?format=html")
        assert export.status_code == 200
        assert "E2E Lab" in export.text
