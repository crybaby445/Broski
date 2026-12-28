from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from fastapi.testclient import TestClient

from broski.api.app import create_app
from broski.core.config import AuthSettings, Settings
from broski.db.session import create_db_engine, create_session_factory, init_db
from broski.domain import users as users_service


@contextmanager
def _auth_client(
    settings: Settings,
) -> Iterator[tuple[TestClient, dict[str, str]]]:
    auth_settings = settings.model_copy(
        update={"auth": AuthSettings(enabled=True)}
    )
    engine = create_db_engine(auth_settings)
    init_db(engine)
    factory = create_session_factory(engine)
    keys: dict[str, str] = {}
    with factory() as session:
        for username, role in (
            ("admin1", "admin"),
            ("operator1", "operator"),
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


def test_auth_login_cookie_and_logout(settings: Settings) -> None:
    with _auth_client(settings) as (client, keys):
        unauthenticated = client.get("/api/projects", follow_redirects=False)
        assert unauthenticated.status_code == 401
        assert unauthenticated.json()["code"] == "unauthenticated"

        root = client.get("/", follow_redirects=False)
        assert root.status_code == 303
        assert root.headers["location"].startswith("/login?next=")

        login_page = client.get("/login")
        assert login_page.status_code == 200
        assert "Operator sign-in" in login_page.text
        assert 'name="api_key"' in login_page.text

        bad = client.post(
            "/login",
            data={"api_key": "wrong", "next": "/"},
            follow_redirects=False,
        )
        assert bad.status_code == 401
        assert "Invalid or inactive API key" in bad.text

        good = client.post(
            "/login",
            data={"api_key": keys["admin1"], "next": "/"},
            follow_redirects=False,
        )
        assert good.status_code == 303
        assert good.headers["location"] == "/"
        assert "broski_api_key=" in good.headers["set-cookie"]
        assert "httponly" in good.headers["set-cookie"].lower()

        projects = client.get("/api/projects")
        assert projects.status_code == 200
        home = client.get("/")
        assert home.status_code == 200
        assert "admin1 · admin" in home.text

        logout = client.get("/logout", follow_redirects=False)
        assert logout.status_code == 303
        assert client.get("/api/projects", follow_redirects=False).status_code == 401


def test_rbac_roles_user_admin_and_actor_identity(settings: Settings) -> None:
    with _auth_client(settings) as (client, keys):
        viewer_headers = {"X-API-Key": keys["viewer1"]}
        operator_headers = {"X-API-Key": keys["operator1"]}
        admin_headers = {"X-API-Key": keys["admin1"]}

        assert client.get("/api/projects", headers=viewer_headers).status_code == 200
        forbidden_create = client.post(
            "/api/projects",
            json={"name": "Viewer Denied"},
            headers=viewer_headers,
        )
        assert forbidden_create.status_code == 403
        assert forbidden_create.json()["code"] == "forbidden"
        assert (
            client.get("/api/users", headers=operator_headers).status_code == 403
        )

        created = client.post(
            "/api/projects",
            json={"name": "Operator Project"},
            headers={**operator_headers, "X-Actor-Id": "spoofed"},
        )
        assert created.status_code == 201
        project_id = created.json()["id"]
        events = client.get(
            f"/api/projects/{project_id}/audit", headers=operator_headers
        ).json()
        created_events = [e for e in events if e["action"] == "project.created"]
        assert created_events
        assert created_events[0]["actor_id"] == "operator1"

        assert (
            client.post(
                "/api/users",
                json={"username": "viewer2", "role": "viewer"},
                headers=operator_headers,
            ).status_code
            == 403
        )

        users = client.get("/api/users", headers=admin_headers)
        assert users.status_code == 200
        assert len(users.json()) == 3
        assert all("api_key" not in item for item in users.json())
        assert all("api_key_hash" not in item for item in users.json())

        new_viewer = client.post(
            "/api/users",
            json={"username": "viewer2", "role": "viewer", "display_name": "Viewer Two"},
            headers=admin_headers,
        )
        assert new_viewer.status_code == 201
        new_viewer_body = new_viewer.json()
        viewer2_key = new_viewer_body["api_key"]
        assert viewer2_key.startswith("broski_")
        assert new_viewer_body["api_key_prefix"] == viewer2_key[:12]
        viewer2_id = new_viewer_body["id"]
        assert (
            client.get("/api/projects", headers={"X-API-Key": viewer2_key}).status_code
            == 200
        )
        assert (
            client.post(
                "/api/projects",
                json={"name": "Denied"},
                headers={"X-API-Key": viewer2_key},
            ).status_code
            == 403
        )

        deactivated = client.patch(
            f"/api/users/{viewer2_id}",
            json={"active": False},
            headers=admin_headers,
        )
        assert deactivated.status_code == 200
        assert deactivated.json()["active"] is False
        assert (
            client.get(
                "/api/projects", headers={"X-API-Key": viewer2_key}
            ).status_code
            == 401
        )

        admin_id = next(
            item["id"] for item in users.json() if item["username"] == "admin1"
        )
        last_admin = client.patch(
            f"/api/users/{admin_id}",
            json={"role": "viewer"},
            headers=admin_headers,
        )
        assert last_admin.status_code == 422
        assert last_admin.json()["code"] == "last_admin"

        operator_id = next(
            item["id"] for item in users.json() if item["username"] == "operator1"
        )
        rotated = client.post(
            f"/api/users/{operator_id}/rotate-key", headers=admin_headers
        )
        assert rotated.status_code == 200
        new_operator_key = rotated.json()["api_key"]
        assert new_operator_key != keys["operator1"]
        assert client.get("/api/projects", headers=operator_headers).status_code == 401
        assert (
            client.get(
                "/api/projects", headers={"X-API-Key": new_operator_key}
            ).status_code
            == 200
        )

        login_viewer = client.post(
            "/login",
            data={"api_key": viewer2_key, "next": "/"},
            follow_redirects=False,
        )
        assert login_viewer.status_code == 401
        login_viewer = client.post(
            "/login",
            data={"api_key": keys["viewer1"], "next": "/"},
            follow_redirects=False,
        )
        assert login_viewer.status_code == 303
        assert (
            client.post(
                "/ui/projects",
                data={"name": "Viewer Web Denied"},
                follow_redirects=False,
            ).status_code
            == 403
        )


def test_auth_disabled_keeps_local_operator_mode(client: TestClient) -> None:
    redirect = client.get("/login", follow_redirects=False)
    assert redirect.status_code == 303
    assert redirect.headers["location"] == "/"
    assert client.get("/api/projects").status_code == 200
    created = client.post(
        "/api/projects",
        json={"name": "Local Mode"},
        headers={"X-Actor-Id": "local-tester"},
    )
    assert created.status_code == 201
    project_id = created.json()["id"]
    audit = client.get(f"/api/projects/{project_id}/audit").json()
    created_event = next(
        event for event in audit if event["action"] == "project.created"
    )
    assert created_event["actor_id"] == "local-tester"
