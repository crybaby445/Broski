from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

FIXTURES = Path(__file__).parent / "fixtures"


def test_sidebar_global_navigation_and_collection_pages(client: TestClient) -> None:
    home = client.get("/")
    assert home.status_code == 200
    assert 'class="sidebar"' in home.text
    for href in (
        'href="/"',
        'href="/projects"',
        'href="/assessments"',
        'href="/findings"',
        'href="/assets"',
        'href="/evidence"',
        'href="/jobs"',
        'href="/plans"',
        'href="/loops"',
        'href="/reports"',
        'href="/research"',
        'href="/validation"',
        'href="/exploitation"',
        'href="/audit"',
        'href="/skills"',
    ):
        assert href in home.text

    created = client.post(
        "/api/projects", json={"name": "Sidebar Lab", "client": "Acme"}
    )
    assert created.status_code == 201
    project_id = created.json()["id"]

    detail = client.get(f"/projects/{project_id}")
    assert detail.status_code == 200
    assert 'aria-current="page"' in detail.text
    assert "Projects" in detail.text

    ingest = client.post(
        f"/api/projects/{project_id}/ingest",
        files={
            "file": (
                "phase3_report.csv",
                (FIXTURES / "phase3_report.csv").read_bytes(),
                "text/csv",
            )
        },
    )
    assert ingest.status_code == 200
    report = client.post(
        f"/api/projects/{project_id}/reports",
        json={"report_type": "technical"},
    )
    assert report.status_code == 201
    plan = client.post(
        f"/api/projects/{project_id}/plans", json={"max_tasks": 1}
    )
    assert plan.status_code == 201
    plan_id = plan.json()["id"]

    expected = {
        "/assessments": ("Assessments", "Sidebar Lab", "Initial assessment"),
        "/findings": ("Findings", "SQL Injection in login", "Sidebar Lab"),
        "/assets": ("Assets &amp; services", "10.10.10.5", "Sidebar Lab"),
        "/evidence": ("Evidence", "phase3_report.csv", "Sidebar Lab"),
        "/jobs": ("Jobs &amp; approvals", "No jobs submitted yet.", "Approvals"),
        "/plans": ("Assessment plans", "Sidebar Lab", plan_id[:8]),
        "/loops": ("Recon loops", "No recon loop runs yet."),
        "/reports": ("Reports", "Sidebar Lab", "technical"),
        "/research": ("Research", "No research items yet."),
        "/validation": ("Validation", "No validation records yet."),
        "/exploitation": ("Exploitation approvals", "No exploitation requests yet."),
        "/audit": ("Audit log", "project.created", "Sidebar Lab"),
    }
    for path, markers in expected.items():
        response = client.get(path)
        assert response.status_code == 200, path
        assert 'class="sidebar"' in response.text
        assert 'aria-current="page"' in response.text
        for marker in markers:
            assert marker in response.text, (path, marker)

    paged = client.get("/findings?per_page=2")
    assert paged.status_code == 200
    assert paged.text.count('data-filter-row="findings"') == 2
    assert "Next" in paged.text

    finding_ids = ingest.json()["finding_ids"]
    bulk = client.post(
        "/ui/findings/bulk-validation",
        data={
            "finding_ids": finding_ids[:2],
            "validation_status": "verified",
            "note": "bulk review",
        },
        follow_redirects=False,
    )
    assert bulk.status_code == 303
    for finding_id in finding_ids[:2]:
        assert (
            client.get(f"/api/findings/{finding_id}").json()["validation_status"]
            == "verified"
        )
    assert "nav-badge" in client.get("/").text
