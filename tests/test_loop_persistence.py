from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from typing import Any

from fastapi.testclient import TestClient

from broski.tools.worker import JobWorker


@contextmanager
def lab_server() -> Iterator[tuple[str, int]]:
    class Handler(BaseHTTPRequestHandler):
        def version_string(self) -> str:
            return "PersistLab/1.0"

        def do_GET(self) -> None:
            body = b"persistent loop lab"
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


def _create_project(
    client: TestClient,
    *,
    methods: list[str],
    host: str,
    port: int,
) -> str:
    created = client.post("/api/projects", json={"name": "Phase 6 Loop Lab"})
    assert created.status_code == 201
    project_id: str = created.json()["id"]
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            "authorizer": "Jane Doe",
            "approval_reference": "ENG-700",
            "valid_from": "2020-01-01T00:00:00Z",
            "valid_until": "2030-01-01T00:00:00Z",
            "authorized_targets": ["127.0.0.1/32"],
            "allowed_methods": methods,
        },
    )
    assert auth.status_code == 200
    rule = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "allow",
            "target_type": "ip",
            "target_value": host,
            "ports": [port],
            "protocols": ["tcp"],
            "confirm": True,
        },
    )
    assert rule.status_code == 201
    return project_id


def test_loop_run_and_steps_persisted_history_and_ui(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with lab_server() as (host, port):
        project_id = _create_project(client, methods=["http_get"], host=host, port=port)
        response = client.post(
            f"/api/projects/{project_id}/loops/recon",
            json={"max_iterations": 3},
            headers={"X-Actor-Id": "looper1"},
        )
        assert response.status_code == 200
        data = response.json()
        loop_run_id = data["loop_run_id"]
        assert loop_run_id
        assert data["status"] == "completed"

        loop_run = client.get(f"/api/loops/{loop_run_id}").json()
        assert loop_run["status"] == "completed"
        assert loop_run["loop_type"] == "recon"
        assert loop_run["max_iterations"] == 3
        assert loop_run["iterations"] == 1
        assert loop_run["requested_by"] == "looper1"
        assert loop_run["stop_reason"] == "no_candidates"
        assert loop_run["pending_job_id"] is None
        assert len(loop_run["steps"]) == 1
        step = loop_run["steps"][0]
        assert step["method"] == "http_get"
        assert step["outcome"] == "succeeded"
        assert step["job_id"]
        assert step["iteration"] == 1

        listing = client.get(f"/api/projects/{project_id}/loops").json()
        assert [item["id"] for item in listing] == [loop_run_id]

        runs = client.get(f"/api/projects/{project_id}/agent-runs").json()
        assert len(runs) == 1
        assert runs[0]["input_summary"]["loop_run_id"] == loop_run_id
        assert runs[0]["output_summary"]["iterations"] == 1

        audit = client.get(f"/api/projects/{project_id}/audit").json()
        actions = [event["action"] for event in audit]
        assert "recon_loop.started" in actions
        assert "recon_loop.step" in actions
        assert "recon_loop.completed" in actions

        detail = client.get(f"/projects/{project_id}")
        assert "Loop runs" in detail.text
        assert f"/loops/{loop_run_id}" in detail.text
        loop_page = client.get(f"/loops/{loop_run_id}")
        assert loop_page.status_code == 200
        assert "Loop steps" in loop_page.text
        assert "http_get" in loop_page.text
        assert "succeeded" in loop_page.text
        assert "Back to project" in loop_page.text


def test_loop_resume_after_approval_via_api(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with lab_server() as (host, port):
        project_id = _create_project(
            client, methods=["http_get", "vuln_scan"], host=host, port=port
        )
        response = client.post(
            f"/api/projects/{project_id}/loops/recon", json={"max_iterations": 4}
        )
        assert response.status_code == 200
        initial = response.json()
        assert initial["status"] == "awaiting_approval"
        loop_run_id = initial["loop_run_id"]
        pending = client.get(
            f"/api/approvals?project_id={project_id}&status=pending"
        ).json()
        assert len(pending) == 1
        approval_id = pending[0]["id"]

        blocked_resume = client.post(f"/api/loops/{loop_run_id}/resume")
        assert blocked_resume.status_code == 409
        assert blocked_resume.json()["code"] == "approval_pending"

        approved = client.post(
            f"/api/approvals/{approval_id}/approve",
            json={"reason": "approved for loop"},
            headers={"X-Actor-Id": "reviewer1"},
        )
        assert approved.status_code == 200
        queued_loop = client.get(f"/api/loops/{loop_run_id}").json()
        assert queued_loop["status"] == "queued"
        assert queued_loop["pending_job_id"]
        job = client.get(f"/api/jobs/{queued_loop['pending_job_id']}").json()
        assert job["status"] == "queued"

        resumed = client.post(
            f"/api/loops/{loop_run_id}/resume",
            headers={"X-Actor-Id": "reviewer1"},
        )
        assert resumed.status_code == 200
        result = resumed.json()
        assert result["status"] == "completed"
        assert result["iterations"] == 2
        assert [step["outcome"] for step in result["steps"]] == ["succeeded", "succeeded"]

        final_loop = client.get(f"/api/loops/{loop_run_id}").json()
        assert final_loop["status"] == "completed"
        assert final_loop["pending_job_id"] is None
        assert final_loop["iterations"] == 2
        assert final_loop["finished_at"] is not None

        jobs = client.get(f"/api/projects/{project_id}/jobs").json()
        assert {job["method"]: job["status"] for job in jobs} == {
            "http_get": "succeeded",
            "vuln_scan": "succeeded",
        }
        evidence = client.get(f"/api/projects/{project_id}/evidence").json()
        assert {item["kind"] for item in evidence} == {"http_response", "vuln_scan"}
        runs = client.get(f"/api/projects/{project_id}/agent-runs").json()
        assert len(runs) == 2
        assert any(run["input_summary"]["resume"] for run in runs)
        audit = client.get(f"/api/projects/{project_id}/audit").json()
        actions = [event["action"] for event in audit]
        assert "recon_loop.resumed" in actions
        assert "recon_loop.step_updated" in actions
        assert "recon_loop.queued" in actions


def test_worker_auto_resumes_loop_after_approval(
    client: TestClient, worker: JobWorker, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with lab_server() as (host, port):
        project_id = _create_project(
            client, methods=["http_get", "vuln_scan"], host=host, port=port
        )
        response = client.post(
            f"/api/projects/{project_id}/loops/recon", json={"max_iterations": 4}
        )
        assert response.status_code == 200
        loop_run_id = response.json()["loop_run_id"]
        pending = client.get(
            f"/api/approvals?project_id={project_id}&status=pending"
        ).json()
        approved = client.post(
            f"/api/approvals/{pending[0]['id']}/approve", json={"reason": "ok"}
        )
        assert approved.status_code == 200
        assert client.get(f"/api/loops/{loop_run_id}").json()["status"] == "queued"

        assert worker.run_once() is True
        loop_run = client.get(f"/api/loops/{loop_run_id}").json()
        assert loop_run["status"] == "completed"
        assert [step["outcome"] for step in loop_run["steps"]] == [
            "succeeded",
            "succeeded",
        ]
        evidence = client.get(f"/api/projects/{project_id}/evidence").json()
        assert {item["kind"] for item in evidence} == {"http_response", "vuln_scan"}


def test_background_loop_runs_via_worker(
    client: TestClient, worker: JobWorker, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with lab_server() as (host, port):
        project_id = _create_project(client, methods=["http_get"], host=host, port=port)
        queued = client.post(
            f"/api/projects/{project_id}/loops/recon",
            json={"max_iterations": 2, "background": True},
            headers={"X-Actor-Id": "scheduler"},
        )
        assert queued.status_code == 200
        data = queued.json()
        assert data["status"] == "queued"
        assert data["stop_reason"] == "queued"
        loop_run_id = data["loop_run_id"]
        assert loop_run_id
        assert client.get(f"/api/loops/{loop_run_id}").json()["status"] == "queued"

        assert worker.run_once() is True
        loop_run = client.get(f"/api/loops/{loop_run_id}").json()
        assert loop_run["status"] == "completed"
        assert loop_run["iterations"] == 1
        assert loop_run["steps"][0]["outcome"] == "succeeded"
        audit = client.get(f"/api/projects/{project_id}/audit").json()
        actions = [event["action"] for event in audit]
        assert "recon_loop.queued" in actions
        assert "recon_loop.started" in actions
        assert "recon_loop.completed" in actions


def test_loop_cancel_cancels_pending_job_and_approval(
    client: TestClient, worker: JobWorker, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with lab_server() as (host, port):
        project_id = _create_project(
            client, methods=["http_get", "vuln_scan"], host=host, port=port
        )
        response = client.post(
            f"/api/projects/{project_id}/loops/recon", json={"max_iterations": 4}
        )
        loop_run_id = response.json()["loop_run_id"]
        loop_run = client.get(f"/api/loops/{loop_run_id}").json()
        pending_job_id = loop_run["pending_job_id"]
        assert pending_job_id

        cancelled = client.post(
            f"/ui/loops/{loop_run_id}/cancel",
            headers={"X-Actor-Id": "operator1"},
            follow_redirects=False,
        )
        assert cancelled.status_code == 303
        loop_run = client.get(f"/api/loops/{loop_run_id}").json()
        assert loop_run["status"] == "cancelled"
        assert loop_run["stop_reason"] == "cancelled"
        assert loop_run["pending_job_id"] is None
        assert loop_run["steps"][-1]["outcome"] == "cancelled"

        job = client.get(f"/api/jobs/{pending_job_id}").json()
        assert job["status"] == "cancelled"
        approvals = client.get(f"/api/approvals?project_id={project_id}").json()
        assert len(approvals) == 1
        assert approvals[0]["status"] == "denied"
        assert approvals[0]["reason"] == "Loop cancelled"
        assert worker.run_once() is False

        cancel_again = client.post(f"/api/loops/{loop_run_id}/cancel")
        assert cancel_again.status_code == 409
        assert cancel_again.json()["code"] == "loop_not_cancellable"
        audit = client.get(f"/api/projects/{project_id}/audit").json()
        actions = [event["action"] for event in audit]
        assert "recon_loop.cancelled" in actions
        assert "job.cancelled" in actions
        assert "approval.denied" in actions
        page = client.get(f"/loops/{loop_run_id}")
        assert "cancelled" in page.text


def test_loop_denial_blocks_loop_and_blocks_resume(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with lab_server() as (host, port):
        project_id = _create_project(
            client, methods=["http_get", "vuln_scan"], host=host, port=port
        )
        response = client.post(
            f"/api/projects/{project_id}/loops/recon", json={"max_iterations": 4}
        )
        loop_run_id = response.json()["loop_run_id"]
        pending = client.get(
            f"/api/approvals?project_id={project_id}&status=pending"
        ).json()
        denied = client.post(
            f"/api/approvals/{pending[0]['id']}/deny",
            json={"reason": "not allowed"},
            headers={"X-Actor-Id": "reviewer1"},
        )
        assert denied.status_code == 200
        loop_run = client.get(f"/api/loops/{loop_run_id}").json()
        assert loop_run["status"] == "blocked"
        assert loop_run["stop_reason"] == "approval_denied"
        assert loop_run["steps"][-1]["outcome"] == "denied"
        assert "Approval denied: not allowed" in loop_run["steps"][-1]["error"]
        assert loop_run["pending_job_id"] is None
        resume = client.post(f"/api/loops/{loop_run_id}/resume")
        assert resume.status_code == 409
        assert resume.json()["code"] == "loop_not_resumable"
        audit = client.get(f"/api/projects/{project_id}/audit").json()
        actions = [event["action"] for event in audit]
        assert "approval.denied" in actions
        assert "recon_loop.blocked" in actions


def test_ui_loop_resume_button(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with lab_server() as (host, port):
        project_id = _create_project(
            client, methods=["http_get", "vuln_scan"], host=host, port=port
        )
        response = client.post(
            f"/api/projects/{project_id}/loops/recon", json={"max_iterations": 4}
        )
        loop_run_id = response.json()["loop_run_id"]
        loop_page = client.get(f"/loops/{loop_run_id}")
        assert "Paused for approval" in loop_page.text
        assert "Resume loop" in loop_page.text
        assert "Cancel loop" in loop_page.text
        pending = client.get(
            f"/api/approvals?project_id={project_id}&status=pending"
        ).json()
        approved = client.post(
            f"/api/approvals/{pending[0]['id']}/approve", json={"reason": "ui resume"}
        )
        assert approved.status_code == 200
        resumed = client.post(
            f"/ui/loops/{loop_run_id}/resume", follow_redirects=False
        )
        assert resumed.status_code == 303
        loop_page = client.get(f"/loops/{loop_run_id}")
        assert "Loop steps" in loop_page.text
        assert "completed" in loop_page.text
        assert "succeeded" in loop_page.text
