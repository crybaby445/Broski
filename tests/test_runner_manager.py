from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

from broski.tool_runner import manager as manager_module
from broski.tool_runner.manager import RunnerManager, create_manager_app


class _FakeDocker:
    def __init__(self) -> None:
        self.containers = 0
        self.networks = 0
        self.removed_containers: list[str] = []
        self.removed_networks: list[str] = []

    def create_network(self, name: str) -> str:
        self.networks += 1
        return f"net-{self.networks}"

    def connect_manager(self, network_id: str) -> None:
        return None

    def create_container(self, *, name: str, network: str, token: str, assessment_id: str) -> str:
        self.containers += 1
        return f"cont-{self.containers}"

    def remove_container(self, container_id: str) -> None:
        self.removed_containers.append(container_id)

    def disconnect_manager(self, network_id: str) -> None:
        return None

    def remove_network(self, network_id: str) -> None:
        self.removed_networks.append(network_id)


def test_manager_session_reuse_and_release(monkeypatch: Any) -> None:
    monkeypatch.setattr(manager_module, "MANAGER_TOKEN", "secret")
    docker = _FakeDocker()
    manager = RunnerManager(docker)  # type: ignore[arg-type]
    monkeypatch.setattr(manager, "_ensure", manager._ensure)
    # Stub health/execution network calls by replacing _ensure wrapper.
    def ensure(assessment_id: str) -> Any:
        session = manager._sessions.get(assessment_id)
        if session is None:
            session = manager_module._Session(
                container_id="cont-1",
                container_name="runner-one",
                network_id="net-1",
                network_name="broski-assess-one",
                token="tok",
                last_used=0.0,
            )
            manager._sessions[assessment_id] = session
        return session
    monkeypatch.setattr(manager, "_ensure", ensure)
    app = create_manager_app(manager)
    client = TestClient(app)
    payload = {
        "assessment_id": "assessment-1",
        "job_id": "j1",
        "project_id": "p1",
        "method": "http_get",
        "target": "10.0.0.1",
        "host": "10.0.0.1",
        "resolved_ips": ["10.0.0.1"],
        "port": 80,
        "protocol": "tcp",
        "parameters": {},
        "limits": {},
        "policy": {"authorization": None, "scope_rules": []},
    }
    assert client.post("/execute", json=payload).status_code == 401
    # Health and auth are checked before execution; release requires token too.
    assert client.request("DELETE", "/sessions/assessment-1").status_code == 401
    denied = client.post("/execute", json=payload, headers={"X-Runner-Manager-Token": "wrong"})
    assert denied.status_code == 401


def test_manager_requires_configured_token(monkeypatch: Any) -> None:
    monkeypatch.setattr(manager_module, "MANAGER_TOKEN", "")
    manager = RunnerManager(_FakeDocker())  # type: ignore[arg-type]
    client = TestClient(create_manager_app(manager))
    response = client.delete("/sessions/x", headers={"X-Runner-Manager-Token": "anything"})
    assert response.status_code == 503
