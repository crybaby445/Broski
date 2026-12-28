from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from fastapi.testclient import TestClient

from broski.api.app import create_app
from broski.core.config import AuthSettings, Settings
from broski.db.session import create_db_engine, create_session_factory, init_db
from broski.domain import users as users_service


@contextmanager
def _auth_setup(
    settings: Settings, *, sso_header: str | None = None
) -> Iterator[tuple[TestClient, dict[str, str]]]:
    auth_settings = settings.model_copy(
        update={
            "auth": AuthSettings(
                enabled=True,
                sso_header=sso_header,
            )
        }
    )
    engine = create_db_engine(auth_settings)
    init_db(engine)
    factory = create_session_factory(engine)
    keys: dict[str, str] = {}
    with factory() as session:
        for username, role in (
            ("admin1", "admin"),
            ("operator1", "operator"),
            ("operator2", "operator"),
            ("operator3", "operator"),
            ("viewer1", "viewer"),
        ):
            _user, key = users_service.create_user(
                session, actor_id="cli", username=username, role=role
            )
            keys[username] = key
    try:
        with TestClient(create_app(auth_settings)) as client:
            yield client, keys
    finally:
        engine.dispose()


def _create_project(client: TestClient, headers: dict[str, str], name: str) -> str:
    response = client.post("/api/projects", json={"name": name}, headers=headers)
    assert response.status_code == 201
    project_id: str = response.json()["id"]
    return project_id


def test_project_membership_acl_enforcement_and_management(
    settings: Settings,
) -> None:
    with _auth_setup(settings) as (client, keys):
        admin_headers = {"X-API-Key": keys["admin1"]}
        creator_headers = {"X-API-Key": keys["operator1"]}
        other_headers = {"X-API-Key": keys["operator2"]}
        viewer_headers = {"X-API-Key": keys["viewer1"]}

        project_id = _create_project(client, creator_headers, "ACL Project")
        members = client.get(
            f"/api/projects/{project_id}/members", headers=creator_headers
        )
        assert members.status_code == 200
        assert [(m["username"], m["role"]) for m in members.json()] == [
            ("operator1", "operator")
        ]

        assert len(client.get("/api/projects", headers=creator_headers).json()) == 1
        assert client.get("/api/projects", headers=other_headers).json() == []
        forbidden = client.get(f"/api/projects/{project_id}", headers=other_headers)
        assert forbidden.status_code == 403
        assert forbidden.json()["code"] == "project_forbidden"
        assert (
            client.get(
                f"/api/projects/{project_id}/audit", headers=other_headers
            ).status_code
            == 403
        )
        assert (
            client.get(
                f"/api/projects/{project_id}/members", headers=viewer_headers
            ).status_code
            == 403
        )

        added = client.post(
            f"/api/projects/{project_id}/members",
            json={"username": "operator2", "role": "operator"},
            headers=creator_headers,
        )
        assert added.status_code == 201
        added_body = added.json()
        assert added_body["username"] == "operator2"
        assert added_body["role"] == "operator"
        member2_id = added_body["id"]
        assert [
            (m["username"], m["role"])
            for m in client.get(
                f"/api/projects/{project_id}/members", headers=other_headers
            ).json()
        ] == [("operator1", "operator"), ("operator2", "operator")]
        assert client.get(
            f"/api/projects/{project_id}", headers=other_headers
        ).status_code == 200
        assert len(client.get("/api/projects", headers=other_headers).json()) == 1

        viewer_member = client.post(
            f"/api/projects/{project_id}/members",
            json={"username": "operator1", "role": "viewer"},
            headers=creator_headers,
        )
        assert viewer_member.status_code == 409
        assert viewer_member.json()["code"] == "project_member_exists"

        added_viewer = client.post(
            f"/api/projects/{project_id}/members",
            json={"username": "operator3", "role": "viewer"},
            headers=other_headers,
        )
        assert added_viewer.status_code == 201
        operator3_headers = {"X-API-Key": keys["operator3"]}
        assert client.get(
            f"/api/projects/{project_id}", headers=operator3_headers
        ).status_code == 200
        viewer_write = client.patch(
            f"/api/projects/{project_id}",
            json={"name": "Blocked Viewer"},
            headers=operator3_headers,
        )
        assert viewer_write.status_code == 403
        assert viewer_write.json()["code"] == "forbidden"
        assert client.post(
            f"/api/projects/{project_id}/members",
            json={"username": "viewer1", "role": "viewer"},
            headers=operator3_headers,
        ).status_code == 403

        updated = client.patch(
            f"/api/projects/{project_id}/members/{added_viewer.json()['id']}",
            json={"role": "operator"},
            headers=creator_headers,
        )
        assert updated.status_code == 200
        assert updated.json()["role"] == "operator"
        assert client.patch(
            f"/api/projects/{project_id}",
            json={"name": "ACL Project Updated"},
            headers=operator3_headers,
        ).status_code == 200

        removed = client.delete(
            f"/api/projects/{project_id}/members/{member2_id}",
            headers=creator_headers,
        )
        assert removed.status_code == 204
        assert client.get(
            f"/api/projects/{project_id}", headers=other_headers
        ).status_code == 403

        admin_access = client.get(
            f"/api/projects/{project_id}", headers=admin_headers
        )
        assert admin_access.status_code == 200
        assert client.get("/api/projects", headers=admin_headers).status_code == 200
        assert len(client.get("/api/projects", headers=admin_headers).json()) >= 1

        audit = client.get(
            f"/api/projects/{project_id}/audit", headers=creator_headers
        ).json()
        actions = [event["action"] for event in audit]
        assert "project.member_added" in actions
        assert "project.member_updated" in actions
        assert "project.member_removed" in actions

        detail = client.get(f"/projects/{project_id}", headers=creator_headers)
        assert detail.status_code == 200
        assert "Project members" in detail.text
        assert 'id="members"' in detail.text
        assert "operator1" in detail.text


def test_audit_and_approvals_are_filtered_by_project_access(
    settings: Settings,
) -> None:
    with _auth_setup(settings) as (client, keys):
        creator_headers = {"X-API-Key": keys["operator1"]}
        other_headers = {"X-API-Key": keys["operator2"]}
        project_a = _create_project(client, creator_headers, "Project A")
        project_b = _create_project(client, creator_headers, "Project B")
        added = client.post(
            f"/api/projects/{project_a}/members",
            json={"username": "operator2", "role": "operator"},
            headers=creator_headers,
        )
        assert added.status_code == 201

        audit_a = client.get(
            f"/api/audit?project_id={project_a}", headers=other_headers
        )
        assert audit_a.status_code == 200
        assert audit_a.json()
        audit_b = client.get(
            f"/api/audit?project_id={project_b}", headers=other_headers
        )
        assert audit_b.status_code == 403
        assert audit_b.json()["code"] == "project_forbidden"
        all_audit = client.get("/api/audit", headers=other_headers)
        assert all_audit.status_code == 200
        assert all(
            event["project_id"] == project_a for event in all_audit.json()
        )

        approvals_other = client.get(
            f"/api/approvals?project_id={project_b}", headers=other_headers
        )
        assert approvals_other.status_code == 403
        assert client.get(
            f"/api/approvals?project_id={project_a}", headers=other_headers
        ).status_code == 200
        assert client.get("/api/approvals", headers=other_headers).json() == []


def test_global_collection_pages_filter_by_project_acl(
    settings: Settings,
) -> None:
    with _auth_setup(settings) as (client, keys):
        op1 = {"X-API-Key": keys["operator1"]}
        op2 = {"X-API-Key": keys["operator2"]}
        admin = {"X-API-Key": keys["admin1"]}
        project_a = _create_project(client, op1, "Global ACL A")
        project_b = _create_project(client, op2, "Global ACL B")
        for project_id, headers in ((project_a, op1), (project_b, op2)):
            plan = client.post(
                f"/api/projects/{project_id}/plans",
                json={"max_tasks": 1, "background": True},
                headers=headers,
            )
            assert plan.status_code == 201

        page_a = client.get("/plans", headers=op1)
        assert page_a.status_code == 200
        assert "Global ACL A" in page_a.text
        assert "Global ACL B" not in page_a.text
        page_b = client.get("/plans", headers=op2)
        assert page_b.status_code == 200
        assert "Global ACL B" in page_b.text
        assert "Global ACL A" not in page_b.text
        page_admin = client.get("/plans", headers=admin)
        assert page_admin.status_code == 200
        assert "Global ACL A" in page_admin.text
        assert "Global ACL B" in page_admin.text


def test_reverse_proxy_sso_header_auth(settings: Settings) -> None:
    with _auth_setup(settings, sso_header="X-Remote-User") as (client, keys):
        sso_headers = {"X-Remote-User": "operator1"}
        assert client.get("/api/projects", headers=sso_headers).status_code == 200
        created = client.post(
            "/api/projects",
            json={"name": "SSO Project"},
            headers=sso_headers,
        )
        assert created.status_code == 201
        project_id = created.json()["id"]
        audit = client.get(
            f"/api/projects/{project_id}/audit", headers=sso_headers
        ).json()
        created_event = next(
            event for event in audit if event["action"] == "project.created"
        )
        assert created_event["actor_id"] == "operator1"
        members = client.get(
            f"/api/projects/{project_id}/members", headers=sso_headers
        ).json()
        assert members[0]["username"] == "operator1"

        unknown = client.get(
            "/api/projects",
            headers={"X-Remote-User": "not-a-user"},
            follow_redirects=False,
        )
        assert unknown.status_code == 401
        assert unknown.json()["code"] == "unauthenticated"

        assert (
            client.get(
                "/api/projects", headers={"X-API-Key": keys["admin1"]}
            ).status_code
            == 200
        )
        home = client.get("/", headers=sso_headers)
        assert home.status_code == 200
        assert "operator1 · operator" in home.text
