from __future__ import annotations

from fastapi.testclient import TestClient


def _create_project_via_ui(client: TestClient) -> str:
    response = client.post(
        "/ui/projects",
        data={"name": "UI Project", "client": "Acme"},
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


def test_ui_authorization_scope_rule_document_and_delete(client: TestClient) -> None:
    project_id = _create_project_via_ui(client)

    auth = client.post(
        f"/ui/projects/{project_id}/authorization",
        data={
            "authorizer": "Jane Doe",
            "approval_reference": "ENG-123",
            "valid_from": "2026-12-01T00:00",
            "valid_until": "2027-01-01T00:00",
            "authorized_targets": "10.10.10.0/24\n*.example.com",
            "allowed_methods": ["http_get", "nmap"],
            "confirm": "true",
        },
        follow_redirects=False,
    )
    assert auth.status_code == 303
    detail = client.get(f"/projects/{project_id}")
    assert "Jane Doe" in detail.text
    assert "10.10.10.0/24" in detail.text
    assert "*.example.com" in detail.text

    upload = client.post(
        f"/ui/projects/{project_id}/authorization/document",
        files={"document": ("approval.txt", b"ui document", "text/plain")},
        follow_redirects=False,
    )
    assert upload.status_code == 303
    detail = client.get(f"/projects/{project_id}")
    assert "approval.txt" in detail.text
    assert "sha256:" in detail.text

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
