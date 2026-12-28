from __future__ import annotations

from fastapi.testclient import TestClient


def test_theme_static_assets_and_branding(client: TestClient) -> None:
    css = client.get("/static/app.css")
    assert css.status_code == 200
    assert "text/css" in css.headers["content-type"]
    assert "--accent" in css.text
    assert ".badge" in css.text
    assert "project-grid" in css.text

    index = client.get("/")
    assert index.status_code == 200
    assert "/static/app.css" in index.text
    assert "BROSKI" in index.text
    assert "Offensive Security Assessment Console" in index.text
    assert "Scope-gated execution" in index.text


def test_project_dashboard_theme_sections_and_stats(client: TestClient) -> None:
    created = client.post(
        "/api/projects", json={"name": "Theme Dashboard", "client": "Acme"}
    )
    assert created.status_code == 201
    project_id = created.json()["id"]

    detail = client.get(f"/projects/{project_id}")
    assert detail.status_code == 200
    for marker in (
        "assessment workspace",
        "Critical / High",
        "Pending approvals",
        'id="authorization"',
        'id="scope"',
        'id="assets"',
        'id="ingest"',
        'id="jobs"',
        'id="findings"',
        'id="evidence"',
        'id="risk"',
        'id="reports"',
        'id="audit"',
        "quicknav",
        "No authorization record yet.",
    ):
        assert marker in detail.text
