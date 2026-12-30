from __future__ import annotations

import hashlib
from typing import Any

from fastapi.testclient import TestClient

from broski.core.config import Settings

AUTH_PAYLOAD: dict[str, Any] = {
    "authorizer": "Jane Doe",
    "approval_reference": "ENG-123",
    "authorized_targets": ["10.10.10.0/24", "*.example.com"],
}


def _create_project(client: TestClient, name: str = "Lab") -> dict[str, Any]:
    response = client.post(
        "/api/projects",
        json={"name": name, "client": "Acme", "default_recon_approval_policy": "consequential"},
        headers={"X-Actor-Id": "tester1"},
    )
    assert response.status_code == 201
    data: dict[str, Any] = response.json()
    return data


def test_project_crud_and_audit(client: TestClient) -> None:
    project = _create_project(client)
    project_id = project["id"]
    assert project["status"] == "draft"
    assert project["restrictions"] == {}
    assert project["authorization"] is None
    assert project["scope_rules"] == []

    listed = client.get("/api/projects")
    assert listed.status_code == 200
    assert [item["id"] for item in listed.json()] == [project_id]

    updated = client.patch(
        f"/api/projects/{project_id}",
        json={"status": "active", "restrictions": {"max_steps": 10, "denied_methods": ["nmap"]}},
        headers={"X-Actor-Id": "tester1"},
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "active"
    assert updated.json()["restrictions"] == {"max_steps": 10, "denied_methods": ["nmap"]}

    invalid_restriction = client.patch(
        f"/api/projects/{project_id}", json={"restrictions": {"bogus": 1}}
    )
    assert invalid_restriction.status_code == 422
    assert invalid_restriction.json()["code"] == "invalid_restrictions"

    audit = client.get(f"/api/projects/{project_id}/audit")
    assert audit.status_code == 200
    events = audit.json()
    assert [event["action"] for event in events[:2]] == ["project.updated", "project.created"]
    updated_event = events[0]
    assert updated_event["actor_id"] == "tester1"
    assert updated_event["before"]["status"] == "draft"
    assert updated_event["after"]["status"] == "active"

    missing = client.get("/api/projects/does-not-exist")
    assert missing.status_code == 404
    assert missing.json()["code"] == "not_found"


def test_authorization_upsert_and_confirmation(client: TestClient) -> None:
    project_id = _create_project(client)["id"]

    created = client.put(
        f"/api/projects/{project_id}/authorization",
        json=AUTH_PAYLOAD,
        headers={"X-Actor-Id": "tester1"},
    )
    assert created.status_code == 200
    authorization = created.json()["authorization"]
    assert authorization["authorized_targets"] == ["10.10.10.0/24", "*.example.com"]
    assert "allowed_methods" not in authorization
    assert "valid_from" not in authorization
    assert "valid_until" not in authorization

    replace_without_confirm = client.put(
        f"/api/projects/{project_id}/authorization",
        json={**AUTH_PAYLOAD, "approval_reference": "ENG-456"},
    )
    assert replace_without_confirm.status_code == 400
    assert replace_without_confirm.json()["code"] == "confirmation_required"

    replaced = client.put(
        f"/api/projects/{project_id}/authorization",
        json={**AUTH_PAYLOAD, "approval_reference": "ENG-456", "confirm": True},
    )
    assert replaced.status_code == 200
    assert replaced.json()["authorization"]["approval_reference"] == "ENG-456"

    invalid_target = client.put(
        f"/api/projects/{project_id}/authorization",
        json={**AUTH_PAYLOAD, "authorized_targets": ["0.0.0.0/0"], "confirm": True},
    )
    assert invalid_target.status_code == 422
    assert invalid_target.json()["code"] == "invalid_authorization"

def test_authorization_sets_exploitation_mode_with_confirm(client: TestClient) -> None:
    project_id = _create_project(client)["id"]
    assert client.get(f"/api/projects/{project_id}").json()["exploitation_mode"] == "copilot"

    # Auto without explicit exploitation-mode confirmation is rejected and nothing saved.
    auto_no_confirm = client.put(
        f"/api/projects/{project_id}/authorization",
        json={**AUTH_PAYLOAD, "exploitation_mode": "auto"},
    )
    assert auto_no_confirm.status_code == 400
    assert auto_no_confirm.json()["code"] == "confirmation_required"
    assert client.get(f"/api/projects/{project_id}").json()["authorization"] is None

    # Invalid mode rejected by the request schema.
    invalid = client.put(
        f"/api/projects/{project_id}/authorization",
        json={**AUTH_PAYLOAD, "exploitation_mode": "yolo", "exploitation_mode_confirm": True},
    )
    assert invalid.status_code == 422

    # Auto with confirmation creates authorization and switches mode.
    auto = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            **AUTH_PAYLOAD,
            "exploitation_mode": "auto",
            "exploitation_mode_confirm": True,
        },
    )
    assert auto.status_code == 200
    assert auto.json()["exploitation_mode"] == "auto"
    assert auto.json()["authorization"]["approval_reference"] == "ENG-123"

    # Replacing authorization can switch back to copilot.
    copilot = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            **AUTH_PAYLOAD,
            "confirm": True,
            "exploitation_mode": "copilot",
        },
    )
    assert copilot.status_code == 200
    assert copilot.json()["exploitation_mode"] == "copilot"

    audit_actions = {
        event["action"]
        for event in client.get(f"/api/projects/{project_id}/audit").json()
    }
    assert "authorization.created" in audit_actions
    assert "project.exploitation_mode_changed" in audit_actions


def test_scope_rules_confirm_crud_and_validation(client: TestClient) -> None:
    project_id = _create_project(client)["id"]

    no_confirm = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "allow",
            "target_type": "cidr",
            "target_value": "10.10.10.0/24",
            "ports": [443, 80],
            "protocols": ["tcp"],
            "methods": ["http_get"],
            "max_rate_per_second": 5,
            "max_concurrency": 2,
        },
    )
    assert no_confirm.status_code == 400
    assert no_confirm.json()["code"] == "confirmation_required"

    created = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "allow",
            "target_type": "cidr",
            "target_value": "10.10.10.0/24",
            "ports": [443, 80],
            "protocols": ["tcp"],
            "methods": ["http_get"],
            "max_rate_per_second": 5,
            "max_concurrency": 2,
            "confirm": True,
        },
        headers={"X-Actor-Id": "tester1"},
    )
    assert created.status_code == 201
    rule = created.json()
    assert rule["ports"] == [80, 443]
    assert rule["methods"] == ["http_get"]

    updated = client.put(
        f"/api/projects/{project_id}/scope-rules/{rule['id']}",
        json={
            "action": "allow",
            "target_type": "cidr",
            "target_value": "10.10.10.0/24",
            "ports": [8080],
            "protocols": ["tcp"],
            "methods": ["http_get", "nmap"],
            "confirm": True,
        },
    )
    assert updated.status_code == 200
    assert updated.json()["ports"] == [8080]
    assert updated.json()["methods"] == ["http_get", "nmap"]

    exclude = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "exclude",
            "target_type": "ip",
            "target_value": "10.10.10.9",
            "confirm": True,
        },
    )
    assert exclude.status_code == 201

    bad_target = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "allow",
            "target_type": "cidr",
            "target_value": "0.0.0.0/0",
            "confirm": True,
        },
    )
    assert bad_target.status_code == 422
    assert bad_target.json()["code"] == "invalid_scope_rule"

    bad_protocol = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "allow",
            "target_type": "cidr",
            "target_value": "10.10.10.0/24",
            "protocols": ["sctp"],
            "confirm": True,
        },
    )
    assert bad_protocol.status_code == 422

    bad_method = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "allow",
            "target_type": "cidr",
            "target_value": "10.10.10.0/24",
            "methods": ["persistence"],
            "confirm": True,
        },
    )
    assert bad_method.status_code == 422

    delete_no_confirm = client.delete(
        f"/api/projects/{project_id}/scope-rules/{rule['id']}"
    )
    assert delete_no_confirm.status_code == 400

    deleted = client.delete(
        f"/api/projects/{project_id}/scope-rules/{rule['id']}?confirm=true",
        headers={"X-Actor-Id": "tester1"},
    )
    assert deleted.status_code == 204

    project = client.get(f"/api/projects/{project_id}").json()
    assert [item["id"] for item in project["scope_rules"]] != [rule["id"]]

    audit = client.get(f"/api/projects/{project_id}/audit").json()
    actions = {event["action"] for event in audit}
    assert {
        "scope_rule.created",
        "scope_rule.updated",
        "scope_rule.deleted",
    }.issubset(actions)


def test_authorization_document_upload_hash_and_sanitization(
    client: TestClient, settings: Settings
) -> None:
    project_id = _create_project(client)["id"]

    missing_auth = client.post(
        f"/api/projects/{project_id}/authorization/document",
        files={"document": ("approval.txt", b"signed approval", "text/plain")},
    )
    assert missing_auth.status_code == 422
    assert missing_auth.json()["code"] == "missing_authorization"

    auth_response = client.put(
        f"/api/projects/{project_id}/authorization", json=AUTH_PAYLOAD
    )
    assert auth_response.status_code == 200

    content = b"signed authorization content"
    uploaded = client.post(
        f"/api/projects/{project_id}/authorization/document",
        files={"document": ("approval.txt", content, "text/plain")},
        headers={"X-Actor-Id": "tester1"},
    )
    assert uploaded.status_code == 200
    body = uploaded.json()
    digest = hashlib.sha256(content).hexdigest()
    assert body["document_filename"] == "approval.txt"
    assert body["document_sha256"] == digest

    auth_dir = settings.app.data_dir / "artifacts" / "projects" / project_id / "authorization"
    stored_files = list(auth_dir.iterdir())
    assert len(stored_files) == 1
    assert stored_files[0].read_bytes() == content

    audit = client.get(f"/api/projects/{project_id}/audit").json()
    upload_event = next(
        event for event in audit if event["action"] == "authorization.document_uploaded"
    )
    assert upload_event["details"]["sha256"] == digest
    assert upload_event["details"]["filename"] == "approval.txt"

    traversal = client.post(
        f"/api/projects/{project_id}/authorization/document",
        files={"document": ("../../evil.txt", b"evil", "text/plain")},
    )
    assert traversal.status_code == 200
    assert traversal.json()["document_filename"] == "evil.txt"
    assert all(path.parent == auth_dir for path in auth_dir.rglob("*") if path.is_file())


def test_policy_evaluate_endpoint(client: TestClient) -> None:
    project_id = _create_project(client)["id"]
    client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            **AUTH_PAYLOAD,
        },
    )
    client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "allow",
            "target_type": "cidr",
            "target_value": "10.10.10.0/24",
            "ports": [80, 443],
            "protocols": ["tcp"],
            "confirm": True,
        },
    )

    allowed = client.post(
        f"/api/projects/{project_id}/policy/evaluate",
        json={"target": "10.10.10.5", "method": "http_get", "port": 80, "protocol": "tcp"},
    )
    assert allowed.status_code == 200
    assert allowed.json()["allowed"] is True
    assert allowed.json()["code"] == "allowed"

    outside = client.post(
        f"/api/projects/{project_id}/policy/evaluate",
        json={"target": "10.10.11.5", "method": "http_get", "port": 80, "protocol": "tcp"},
    )
    assert outside.json()["allowed"] is False
    assert outside.json()["code"] == "target_outside_authorization"

    approval = client.post(
        f"/api/projects/{project_id}/policy/evaluate",
        json={"target": "10.10.10.5", "method": "vuln_scan", "port": 443, "protocol": "tcp"},
    )
    assert approval.json()["allowed"] is True
    assert approval.json()["requires_approval"] is True

    bad_port = client.post(
        f"/api/projects/{project_id}/policy/evaluate",
        json={"target": "10.10.10.5", "method": "http_get", "port": 8080, "protocol": "tcp"},
    )
    assert bad_port.json()["code"] == "port_not_in_scope"


def test_project_delete_requires_confirm_and_audit_persists(client: TestClient) -> None:
    project_id = _create_project(client)["id"]

    no_confirm = client.delete(f"/api/projects/{project_id}")
    assert no_confirm.status_code == 400
    assert no_confirm.json()["code"] == "confirmation_required"

    deleted = client.delete(
        f"/api/projects/{project_id}?confirm=true",
        headers={"X-Actor-Id": "tester1"},
    )
    assert deleted.status_code == 204
    assert client.get(f"/api/projects/{project_id}").status_code == 404

    audit = client.get(f"/api/audit?project_id={project_id}")
    assert audit.status_code == 200
    actions = [event["action"] for event in audit.json()]
    assert "project.created" in actions
    assert "project.deleted" in actions


def test_methods_endpoint(client: TestClient) -> None:
    response = client.get("/api/methods")
    assert response.status_code == 200
    methods = {item["name"]: item for item in response.json()}
    assert methods["vuln_scan"]["tier"] == 3
    assert methods["vuln_scan"]["requires_approval"] is True
    assert methods["http_get"]["tier"] == 1
    assert methods["http_get"]["requires_approval"] is False
