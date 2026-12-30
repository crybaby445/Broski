from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from broski.core.config import Settings
from broski.db.models import Finding, Job, RiskAssessment
from broski.domain.evidence import create_evidence


def _create_project_via_ui(client: TestClient) -> str:
    response = client.post(
        "/ui/projects",
        data={"name": "UI Project", "client": "Acme", "goal": "Assess the UI Project target."},
        follow_redirects=False,
    )
    assert response.status_code == 303
    location = response.headers["location"]
    return location.rsplit("/", 1)[-1]


def test_projects_index_and_create(client: TestClient) -> None:
    index = client.get("/")
    assert index.status_code == 200
    assert "Projects" in index.text

    project_id = _create_project_via_ui(client)
    detail = client.get(f"/projects/{project_id}")
    assert detail.status_code == 200
    assert "UI Project" in detail.text
    assert "No authorization record yet." in detail.text


def test_ui_authorization_exploitation_mode(client: TestClient) -> None:
    project_id = _create_project_via_ui(client)
    detail = client.get(f"/projects/{project_id}")
    assert "Exploitation phase mode" in detail.text
    assert "I approve <strong>auto-exploit</strong>" in detail.text

    # Selecting auto without the auto-approval checkbox is rejected.
    rejected = client.post(
        f"/ui/projects/{project_id}/authorization",
        data={
            "authorizer": "Jane Doe",
            "approval_reference": "ENG-123",
            "authorized_targets": "10.10.10.0/24",
            "confirm": "true",
            "exploitation_mode": "auto",
        },
    )
    assert rejected.status_code == 400
    assert client.get(f"/api/projects/{project_id}").json()["exploitation_mode"] == "copilot"

    approved = client.post(
        f"/ui/projects/{project_id}/authorization",
        data={
            "authorizer": "Jane Doe",
            "approval_reference": "ENG-123",
            "authorized_targets": "10.10.10.0/24",
            "confirm": "true",
            "exploitation_mode": "auto",
            "exploitation_mode_confirm": "true",
        },
        follow_redirects=False,
    )
    assert approved.status_code == 303
    assert client.get(f"/api/projects/{project_id}").json()["exploitation_mode"] == "auto"
    detail = client.get(f"/projects/{project_id}")
    assert "auto — PoCs run without approval" in detail.text


def test_ui_authorization_scope_rule_document_and_delete(client: TestClient) -> None:
    project_id = _create_project_via_ui(client)

    auth = client.post(
        f"/ui/projects/{project_id}/authorization",
        data={
            "authorizer": "Jane Doe",
            "approval_reference": "ENG-123",
            "authorized_targets": "10.10.10.0/24\n*.example.com",
            "confirm": "true",
        },
        follow_redirects=False,
    )
    assert auth.status_code == 303
    detail = client.get(f"/projects/{project_id}")
    assert "Jane Doe" in detail.text
    assert "10.10.10.0/24" in detail.text
    assert "*.example.com" in detail.text
    assert "Upload authorization document" not in detail.text

    missing_confirm = client.post(
        f"/ui/projects/{project_id}/scope-rules",
        data={
            "action": "allow",
            "target_type": "cidr",
            "target_value": "10.10.10.0/24",
            "ports": "80, 443",
            "protocols": "tcp",
            "methods": ["http_get"],
        },
        follow_redirects=False,
    )
    assert missing_confirm.status_code == 400
    assert "Explicit confirmation required" in missing_confirm.text

    added = client.post(
        f"/ui/projects/{project_id}/scope-rules",
        data={
            "action": "allow",
            "target_type": "cidr",
            "target_value": "10.10.10.0/24",
            "ports": "80, 443",
            "protocols": "tcp",
            "methods": ["http_get"],
            "confirm": "true",
        },
        follow_redirects=False,
    )
    assert added.status_code == 303

    project = client.get(f"/api/projects/{project_id}").json()
    assert len(project["scope_rules"]) == 1
    rule_id = project["scope_rules"][0]["id"]
    assert project["scope_rules"][0]["ports"] == [80, 443]
    audit_events = client.get(f"/api/projects/{project_id}/audit").json()
    assert audit_events[0]["action"] == "scope_rule.created"

    delete_missing_confirm = client.post(
        f"/ui/projects/{project_id}/scope-rules/{rule_id}/delete",
        data={},
        follow_redirects=False,
    )
    assert delete_missing_confirm.status_code == 400

    deleted = client.post(
        f"/ui/projects/{project_id}/scope-rules/{rule_id}/delete",
        data={"confirm": "true"},
        follow_redirects=False,
    )
    assert deleted.status_code == 303
    project = client.get(f"/api/projects/{project_id}").json()
    assert project["scope_rules"] == []


def test_ui_rename_project(client: TestClient) -> None:
    project_id = _create_project_via_ui(client)
    detail = client.get(f"/projects/{project_id}")
    assert detail.status_code == 200
    assert f'action="/ui/projects/{project_id}/name"' in detail.text
    assert "Update project name" in detail.text

    renamed = client.post(
        f"/ui/projects/{project_id}/name",
        data={"name": "Renamed UI Project"},
        follow_redirects=False,
    )
    assert renamed.status_code == 303
    assert renamed.headers["location"] == f"/projects/{project_id}#project-settings"
    stored = client.get(f"/api/projects/{project_id}").json()
    assert stored["name"] == "Renamed UI Project"
    page = client.get(f"/projects/{project_id}")
    assert "Renamed UI Project" in page.text
    actions = [event["action"] for event in client.get(f"/api/projects/{project_id}/audit").json()]
    assert "project.updated" in actions


def test_ui_delete_project_requires_confirm_and_redirects(client: TestClient) -> None:
    project_id = _create_project_via_ui(client)
    detail = client.get(f"/projects/{project_id}")
    assert detail.status_code == 200
    assert "Danger zone" in detail.text
    assert f'action="/ui/projects/{project_id}/delete"' in detail.text

    home = client.get("/")
    assert f'action="/ui/projects/{project_id}/delete"' in home.text

    missing_confirm = client.post(
        f"/ui/projects/{project_id}/delete",
        data={},
        follow_redirects=False,
    )
    assert missing_confirm.status_code == 400
    assert "Explicit confirmation required" in missing_confirm.text
    assert client.get(f"/api/projects/{project_id}").status_code == 200

    deleted = client.post(
        f"/ui/projects/{project_id}/delete",
        data={"confirm": "true"},
        follow_redirects=False,
    )
    assert deleted.status_code == 303
    assert deleted.headers["location"] == "/"
    assert client.get(f"/api/projects/{project_id}").status_code == 404
    assert f'href="/projects/{project_id}"' not in client.get("/").text


def test_ui_finding_single_and_bulk_delete(
    client: TestClient, session: Session
) -> None:
    project_id = _create_project_via_ui(client)
    for index in range(3):
        session.add(
            Finding(
                project_id=project_id,
                title=f"Deletable Finding {index}",
                description="Finding deletion UI test.",
                severity="info",
                source="test",
                validation_status="unverified",
                dedupe_fingerprint=f"{index + 1:064d}",
            )
        )
    session.commit()
    findings = client.get(f"/api/projects/{project_id}/findings").json()
    assert len(findings) == 3
    by_title = {finding["title"]: finding for finding in findings}

    page = client.get("/findings")
    assert page.status_code == 200
    assert 'formaction="/ui/findings/bulk-delete"' in page.text
    assert "Delete selected" in page.text
    assert "/ui/findings/bulk-delete" in page.text
    for finding in findings:
        assert f'action="/ui/findings/{finding["id"]}/delete"' in page.text

    single_id = by_title["Deletable Finding 0"]["id"]
    no_confirm = client.post(
        f"/ui/findings/{single_id}/delete",
        data={"next": "/findings"},
        follow_redirects=False,
    )
    assert no_confirm.status_code == 400
    assert "Explicit confirmation required" in no_confirm.text
    assert client.get(f"/api/findings/{single_id}").status_code == 200

    deleted = client.post(
        f"/ui/findings/{single_id}/delete",
        data={"confirm": "true", "next": "/findings"},
        follow_redirects=False,
    )
    assert deleted.status_code == 303
    assert deleted.headers["location"] == "/findings"
    assert client.get(f"/api/findings/{single_id}").status_code == 404
    audit_actions = [
        event["action"]
        for event in client.get(f"/api/projects/{project_id}/audit").json()
    ]
    assert "finding.deleted" in audit_actions

    remaining = client.get(f"/api/projects/{project_id}/findings").json()
    assert len(remaining) == 2
    remaining_ids = [finding["id"] for finding in remaining]
    detail = client.get(f"/findings/{remaining_ids[0]}")
    assert detail.status_code == 200
    assert f'action="/ui/findings/{remaining_ids[0]}/delete"' in detail.text

    missing_bulk_confirm = client.post(
        "/ui/findings/bulk-delete",
        data={"finding_ids": remaining_ids},
        follow_redirects=False,
    )
    assert missing_bulk_confirm.status_code == 400
    assert "Explicit confirmation required" in missing_bulk_confirm.text
    assert len(client.get(f"/api/projects/{project_id}/findings").json()) == 2

    no_selection = client.post(
        "/ui/findings/bulk-delete",
        data={"confirm": "true"},
        follow_redirects=False,
    )
    assert no_selection.status_code == 422
    assert "Select at least one finding" in no_selection.text

    bulk_deleted = client.post(
        "/ui/findings/bulk-delete",
        data={"finding_ids": remaining_ids, "confirm": "true", "next": "/findings"},
        follow_redirects=False,
    )
    assert bulk_deleted.status_code == 303
    assert bulk_deleted.headers["location"] == "/findings"
    assert client.get(f"/api/projects/{project_id}/findings").json() == []
    for finding_id in remaining_ids:
        assert client.get(f"/api/findings/{finding_id}").status_code == 404


def test_ui_displays_tool_results_and_evidence(
    client: TestClient, session: Session, settings: Settings
) -> None:
    project_id = _create_project_via_ui(client)
    job = Job(
        project_id=project_id,
        method="http_get",
        target="127.0.0.1",
        port=8080,
        protocol="tcp",
        parameters={"follow_redirects": True},
        status="succeeded",
        requested_by="local-operator",
        result_summary={"summary": {"status_code": 200}},
    )
    session.add(job)
    session.flush()
    raw_output = b'{"status_code": 200, "body_preview": "hello tool result"}'
    evidence = create_evidence(
        session,
        project_id=project_id,
        job_id=job.id,
        kind="http_response",
        filename="http_get.json",
        content=raw_output,
        data_dir=settings.app.data_dir,
        details={"status_code": 200, "body_preview": "hello tool result"},
    )
    job.result_summary = {
        "summary": {"status_code": 200, "body_preview": "hello tool result"},
        "evidence": [
            {
                "id": evidence.id,
                "kind": evidence.kind,
                "filename": evidence.filename,
                "sha256": evidence.sha256,
            }
        ],
    }
    session.commit()

    project_page = client.get(f"/projects/{project_id}")
    assert project_page.status_code == 200
    assert "View result" in project_page.text
    assert "hello tool result" in project_page.text
    assert f'href="/jobs/{job.id}"' in project_page.text
    assert f'href="/evidence/{evidence.id}"' in project_page.text

    jobs_page = client.get("/jobs")
    assert jobs_page.status_code == 200
    assert "hello tool result" in jobs_page.text

    job_page = client.get(f"/jobs/{job.id}")
    assert job_page.status_code == 200
    assert "Tool result" in job_page.text
    assert "hello tool result" in job_page.text
    assert "http_get.json" in job_page.text
    assert f'href="/evidence/{evidence.id}/download"' in job_page.text

    evidence_page = client.get(f"/evidence/{evidence.id}")
    assert evidence_page.status_code == 200
    assert "Raw output preview" in evidence_page.text
    assert "hello tool result" in evidence_page.text

    download = client.get(f"/evidence/{evidence.id}/download")
    assert download.status_code == 200
    assert download.content == raw_output
    assert "attachment" in download.headers["content-disposition"]


def test_ui_finding_detail_risk_evidence_and_validation(
    client: TestClient, session: Session, settings: Settings
) -> None:
    project_id = _create_project_via_ui(client)
    evidence = create_evidence(
        session,
        project_id=project_id,
        job_id=None,
        kind="nuclei_jsonl",
        filename="nuclei.jsonl",
        content=b'{"template-id":"xss"}\n',
        data_dir=settings.app.data_dir,
        details={"template": "xss"},
    )
    finding = Finding(
        project_id=project_id,
        title="Reflected XSS",
        description="Reflected script execution in the search parameter.",
        severity="high",
        cwe="CWE-79",
        cve_refs=["CVE-2026-0001"],
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        asset_identifier="127.0.0.1",
        port=8080,
        protocol="tcp",
        service="http",
        source="live",
        source_name="nuclei",
        evidence_ids=[evidence.id],
        validation_status="unverified",
        dedupe_fingerprint="a" * 64,
        dedupe_count=2,
        details={"job_id": "source-job-id", "live_matches": [{"parameter": "q"}]},
    )
    session.add(finding)
    session.flush()
    risk = RiskAssessment(
        finding_id=finding.id,
        project_id=project_id,
        severity_score=8.0,
        exploitability_score=7.0,
        asset_criticality_score=6.0,
        business_impact_score=7.5,
        exposure_score=8.5,
        evidence_quality_score=5.0,
        computed_score=7.4,
        computed_priority="high",
        rationale="Public web asset with reflected input.",
        llm_rationale="Likely exploitable from the unauthenticated interface.",
        llm_provider="mock",
        llm_model="mock-model",
    )
    session.add(risk)
    session.commit()

    project_page = client.get(f"/projects/{project_id}")
    assert project_page.status_code == 200
    assert f'href="/findings/{finding.id}"' in project_page.text

    findings_page = client.get("/findings")
    assert findings_page.status_code == 200
    assert f'href="/findings/{finding.id}"' in findings_page.text

    detail = client.get(f"/findings/{finding.id}")
    assert detail.status_code == 200
    assert "Reflected XSS" in detail.text
    assert "Reflected script execution" in detail.text
    assert "CWE-79" in detail.text
    assert "CVE-2026-0001" in detail.text
    assert "CVSS:3.1" in detail.text
    assert "Public web asset with reflected input." in detail.text
    assert "Likely exploitable from the unauthenticated interface." in detail.text
    assert "nuclei.jsonl" in detail.text
    assert f'href="/evidence/{evidence.id}"' in detail.text
    assert 'href="/jobs/source-job-id"' in detail.text
    assert "live_matches" in detail.text

    updated = client.post(
        f"/ui/findings/{finding.id}/validation",
        data={
            "validation_status": "supported",
            "note": "Confirmed in lab",
            "next": f"/findings/{finding.id}",
        },
        follow_redirects=False,
    )
    assert updated.status_code == 303
    assert updated.headers["location"] == f"/findings/{finding.id}"
    refreshed = client.get(f"/findings/{finding.id}")
    assert "supported" in refreshed.text
    assert "Confirmed in lab" in refreshed.text
