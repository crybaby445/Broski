from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient

from broski.agents.providers import LLMMessage, LLMProvider, LLMResponse
from broski.api.app import create_app
from broski.api.deps import get_llm_provider
from broski.core.config import Settings


@contextmanager
def lab_server() -> Iterator[tuple[str, int]]:
    class Handler(BaseHTTPRequestHandler):
        def version_string(self) -> str:
            return "LoopLab/1.0"

        def do_GET(self) -> None:
            body = b"loop lab response"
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


class FakeLoopProvider(LLMProvider):
    name = "fake-loop"
    model = "fake-loop-model"

    def __init__(self, candidate_index: int) -> None:
        self.candidate_index = candidate_index
        self.calls = 0

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        self.calls += 1
        assert "recon-loop-planning" in (system or "")
        assert "Skill methodology" in (system or "")
        payload = json.loads(messages[0].content)
        assert payload["candidates"]
        return LLMResponse(
            text=json.dumps(
                {
                    "candidate_index": self.candidate_index,
                    "reason": "selected by fake planner",
                }
            ),
            provider=self.name,
            model=self.model,
            usage={"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6},
        )


def _app_with_provider(settings: Settings, provider: LLMProvider) -> FastAPI:
    app = create_app(settings)
    app.dependency_overrides[get_llm_provider] = lambda: provider
    return app


def _create_loop_project(
    client: TestClient,
    *,
    methods: list[str],
    rules: list[dict[str, Any]],
    restrictions: dict[str, Any] | None = None,
) -> str:
    created = client.post(
        "/api/projects",
        json={
            "name": "Loop Lab",
            "restrictions": restrictions or {},
            "default_recon_approval_policy": "consequential",
        },
    )
    assert created.status_code == 201
    project_id: str = created.json()["id"]
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            "authorizer": "Jane Doe",
            "approval_reference": "ENG-321",
            "authorized_targets": ["127.0.0.1/32"],
        },
    )
    assert auth.status_code == 200
    for rule in rules:
        payload = {**rule, "confirm": True}
        if methods and not rule.get("methods"):
            payload["methods"] = methods
        response = client.post(
            f"/api/projects/{project_id}/scope-rules",
            json=payload,
        )
        assert response.status_code == 201
    return project_id


def test_recon_loop_executes_and_suppresses_duplicate_actions(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with lab_server() as (host, port):
        project_id = _create_loop_project(
            client,
            methods=["http_get"],
            rules=[
                {
                    "action": "allow",
                    "target_type": "ip",
                    "target_value": host,
                    "ports": [port],
                    "protocols": ["tcp"],
                }
            ],
        )
        response = client.post(
            f"/api/projects/{project_id}/loops/recon",
            json={"max_iterations": 3},
            headers={"X-Actor-Id": "looper1"},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "completed"
        assert data["stop_reason"] == "no_candidates"
        assert data["iterations"] == 1
        assert len(data["steps"]) == 1
        step = data["steps"][0]
        assert step["method"] == "http_get"
        assert step["target"] == host
        assert step["port"] == port
        assert step["protocol"] == "tcp"
        assert step["outcome"] == "succeeded"
        assert step["job_id"]
        assert data["llm_used"] is False
        assert data["llm_errors"]

        jobs = client.get(f"/api/projects/{project_id}/jobs").json()
        assert len(jobs) == 1
        assert jobs[0]["status"] == "succeeded"
        evidence = client.get(f"/api/projects/{project_id}/evidence").json()
        assert len(evidence) == 1
        assert evidence[0]["kind"] == "http_response"
        assets = client.get(f"/api/projects/{project_id}/assets").json()
        assert assets[0]["identifier"] == host
        services = client.get(f"/api/projects/{project_id}/services").json()
        assert any(service["port"] == port for service in services)

        runs = client.get(f"/api/projects/{project_id}/agent-runs").json()
        assert len(runs) == 1
        assert runs[0]["agent_name"] == "recon_loop"
        assert runs[0]["status"] == "succeeded"
        assert runs[0]["output_summary"]["iterations"] == 1
        assert runs[0]["output_summary"]["llm_used"] is False

        audit = client.get(f"/api/projects/{project_id}/audit").json()
        actions = [event["action"] for event in audit]
        assert "recon_loop.started" in actions
        assert "recon_loop.step" in actions
        assert "recon_loop.completed" in actions
        assert "job.submitted" in actions
        assert "job.started" in actions
        assert "job.succeeded" in actions

        second = client.post(
            f"/api/projects/{project_id}/loops/recon", json={"max_iterations": 3}
        )
        assert second.status_code == 200
        assert second.json()["status"] == "completed"
        assert second.json()["iterations"] == 0
        assert second.json()["stop_reason"] == "no_candidates"
        assert len(client.get(f"/api/projects/{project_id}/jobs").json()) == 1


def test_recon_loop_pauses_for_approval_gated_method(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with lab_server() as (host, port):
        project_id = _create_loop_project(
            client,
            methods=["http_get", "vuln_scan"],
            rules=[
                {
                    "action": "allow",
                    "target_type": "ip",
                    "target_value": host,
                    "ports": [port],
                    "protocols": ["tcp"],
                }
            ],
        )
        response = client.post(
            f"/api/projects/{project_id}/loops/recon", json={"max_iterations": 4}
        )
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "awaiting_approval"
        assert data["stop_reason"] == "approval_required"
        assert data["iterations"] == 2
        assert [step["outcome"] for step in data["steps"]] == [
            "succeeded",
            "awaiting_approval",
        ]
        assert data["steps"][1]["method"] == "vuln_scan"
        assert data["steps"][1]["job_id"]

        jobs = client.get(f"/api/projects/{project_id}/jobs").json()
        by_method = {job["method"]: job for job in jobs}
        assert by_method["http_get"]["status"] == "succeeded"
        assert by_method["vuln_scan"]["status"] == "pending_approval"
        assert by_method["vuln_scan"]["requires_approval"] is True
        approvals = client.get(
            f"/api/approvals?project_id={project_id}&status=pending"
        ).json()
        assert len(approvals) == 1
        evidence = client.get(f"/api/projects/{project_id}/evidence").json()
        assert len(evidence) == 1
        assert evidence[0]["kind"] == "http_response"
        audit = client.get(f"/api/projects/{project_id}/audit").json()
        actions = [event["action"] for event in audit]
        assert "approval.requested" in actions
        assert "recon_loop.step" in actions


def test_recon_loop_llm_planner_selects_among_candidates(settings: Settings) -> None:
    provider = FakeLoopProvider(candidate_index=1)
    app = _app_with_provider(settings, provider)
    with lab_server() as (host, port_a), lab_server() as (_host_b, port_b):
        low_port, high_port = sorted((port_a, port_b))
        with TestClient(app) as client:
            project_id = _create_loop_project(
                client,
                methods=["http_get"],
                rules=[
                    {
                        "action": "allow",
                        "target_type": "ip",
                        "target_value": host,
                        "ports": [low_port, high_port],
                        "protocols": ["tcp"],
                    }
                ],
            )
            response = client.post(
                f"/api/projects/{project_id}/loops/recon",
                json={"max_iterations": 1},
            )
            assert response.status_code == 200
            data = response.json()
            assert data["status"] == "max_iterations"
            assert data["iterations"] == 1
            step = data["steps"][0]
            assert step["port"] == high_port
            assert step["llm_reason"] == "selected by fake planner"
            assert data["llm_used"] is True
            assert data["llm_calls"] == 1
            assert data["llm_total_tokens"] == 6
            assert data["skill_id"] == "recon-loop-planning"
            assert data["skill_version"] == "1.0.0"
            assert provider.calls == 1
            jobs = client.get(f"/api/projects/{project_id}/jobs").json()
            assert len(jobs) == 1
            assert jobs[0]["port"] == high_port
            runs = client.get(f"/api/projects/{project_id}/agent-runs").json()
            assert runs[0]["provider"] == "fake-loop"
            assert runs[0]["model"] == "fake-loop-model"
            assert runs[0]["skill_id"] == "recon-loop-planning"
            assert runs[0]["skill_version"] == "1.0.0"


def test_recon_loop_stops_on_project_step_budget(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with lab_server() as (host, port_a), lab_server() as (_host_b, port_b):
        project_id = _create_loop_project(
            client,
            methods=["http_get"],
            restrictions={"max_steps": 1},
            rules=[
                {
                    "action": "allow",
                    "target_type": "ip",
                    "target_value": host,
                    "ports": [port_a, port_b],
                    "protocols": ["tcp"],
                }
            ],
        )
        response = client.post(
            f"/api/projects/{project_id}/loops/recon", json={"max_iterations": 3}
        )
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "blocked"
        assert data["stop_reason"] == "budget_exhausted"
        assert data["iterations"] == 2
        assert data["steps"][0]["outcome"] == "succeeded"
        assert data["steps"][1]["outcome"] == "denied"
        assert data["steps"][1]["policy_code"] == "step_budget_exceeded"
        jobs = client.get(f"/api/projects/{project_id}/jobs").json()
        assert len(jobs) == 1
        audit = client.get(f"/api/projects/{project_id}/audit").json()
        assert any(
            event["action"] == "tool.request_denied"
            and event["details"]["code"] == "step_budget_exceeded"
            for event in audit
        )


def test_recon_loop_blocks_candidate_outside_authorization(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    project_id = _create_loop_project(
        client,
        methods=["http_get"],
        rules=[
            {
                "action": "allow",
                "target_type": "ip",
                "target_value": "10.9.9.9",
                "ports": [80],
                "protocols": ["tcp"],
                "methods": ["http_get"],
            }
        ],
    )
    response = client.post(
        f"/api/projects/{project_id}/loops/recon", json={"max_iterations": 2}
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "blocked"
    assert data["stop_reason"] == "all_candidates_denied"
    assert data["iterations"] == 1
    step = data["steps"][0]
    assert step["target"] == "10.9.9.9"
    assert step["outcome"] == "denied"
    assert step["policy_code"] == "target_outside_authorization"
    assert client.get(f"/api/projects/{project_id}/jobs").json() == []
    assert client.get(f"/api/projects/{project_id}/evidence").json() == []
    audit = client.get(f"/api/projects/{project_id}/audit").json()
    assert any(
        event["action"] == "tool.request_denied"
        and event["details"]["code"] == "target_outside_authorization"
        for event in audit
    )


def test_ui_shows_quick_run_loop_and_missing_auth_feedback(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    created = client.post("/api/projects", json={"name": "Loop UI Guidance"})
    project_id = created.json()["id"]
    detail = client.get(f"/projects/{project_id}")
    assert detail.status_code == 200
    assert "Run recon loop" in detail.text
    assert "Customize loop / submit job" in detail.text
    assert "Setup required" in detail.text
    assert "authorization record" in detail.text

    response = client.post(
        f"/ui/projects/{project_id}/loops/recon",
        data={"max_iterations": "3"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    location = response.headers["location"]
    assert "loop_status=blocked" in location
    assert "loop_reason=missing_authorization" in location
    page = client.get(location)
    assert "Recon loop blocked" in page.text
    assert "missing_authorization" in page.text


def test_recon_loop_ui_form_and_validation(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with lab_server() as (host, port):
        project_id = _create_loop_project(
            client,
            methods=["http_get"],
            rules=[
                {
                    "action": "allow",
                    "target_type": "ip",
                    "target_value": host,
                    "ports": [port],
                    "protocols": ["tcp"],
                }
            ],
        )
        invalid = client.post(
            f"/api/projects/{project_id}/loops/recon", json={"max_iterations": 0}
        )
        assert invalid.status_code == 422

        response = client.post(
            f"/ui/projects/{project_id}/loops/recon",
            data={"max_iterations": "2"},
            follow_redirects=False,
        )
        assert response.status_code == 303
        detail = client.get(f"/projects/{project_id}")
        assert "Run recon loop" in detail.text
        assert "succeeded" in detail.text
        assert "http_get" in detail.text
        assert len(client.get(f"/api/projects/{project_id}/jobs").json()) == 1
