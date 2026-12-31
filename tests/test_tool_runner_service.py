from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

from broski.core.config import ToolSettings
from broski.tool_runner import service as service_module
from broski.tool_runner.contracts import result_from_payload, result_to_payload
from broski.tools.base import ToolResult


def test_result_payload_roundtrip() -> None:
    result = ToolResult(
        summary={"ok": True},
        raw_output=b"hello",
        raw_filename="out.txt",
        evidence_kind="test",
    )
    restored = result_from_payload(result_to_payload(result))
    assert restored.raw_output == b"hello"
    assert restored.summary == {"ok": True}


def test_tool_runner_execute_requires_token_and_returns_result(monkeypatch: Any) -> None:
    class _Adapter:
        def execute(self, context: Any) -> ToolResult:
            return ToolResult(
                summary={"target": context.target},
                raw_output=b"payload",
                raw_filename="out.txt",
                evidence_kind="test",
            )

    monkeypatch.setenv("BROSKI_TOOL_RUNNER_TOKEN", "secret")
    monkeypatch.setattr(service_module, "get_adapter", lambda method: _Adapter())
    app = service_module.create_tool_runner_app(ToolSettings())
    client = TestClient(app)
    assert client.get("/health").status_code == 200

    payload = {
        "job_id": "job-1",
        "project_id": "project-1",
        "method": "http_get",
        "target": "10.0.0.5",
        "host": "10.0.0.5",
        "resolved_ips": ["10.0.0.5"],
        "port": 80,
        "protocol": "tcp",
        "parameters": {},
        "limits": {},
        "policy": {"authorization": None, "scope_rules": []},
    }
    assert client.post("/execute", json=payload).status_code == 401
    response = client.post(
        "/execute", json=payload, headers={"X-Tool-Runner-Token": "secret"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "succeeded"
    assert result_from_payload(body["result"]).raw_output == b"payload"
