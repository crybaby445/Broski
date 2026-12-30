from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.agents.base import AgentContext, AgentOutcome
from broski.db.models import AuditEvent, utcnow
from broski.domain import plans as plans_service
from broski.domain import projects as project_service
from broski.domain.pdf import markdown_to_pdf
from broski.tools.worker import JobWorker


@contextmanager
def lab_server() -> Iterator[tuple[str, int]]:
    class Handler(BaseHTTPRequestHandler):
        def version_string(self) -> str:
            return "HardenLab/1.0"

        def do_GET(self) -> None:
            body = b"hardening lab response"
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


def _create_project(client: TestClient, name: str = "Hardening Lab") -> str:
    created = client.post(
        "/api/projects",
        json={
            "name": name,
            "default_recon_approval_policy": "consequential",
        },
    )
    assert created.status_code == 201
    project_id: str = created.json()["id"]
    return project_id


def _setup_loop_project(client: TestClient, host: str, port: int) -> str:
    project_id = _create_project(client, name="Auto Resume Plan Lab")
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            "authorizer": "Jane Doe",
            "approval_reference": "ENG-1100",
            "authorized_targets": ["127.0.0.1/32"],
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
            "methods": ["http_get", "vuln_scan"],
            "confirm": True,
        },
    )
    assert rule.status_code == 201
    return project_id


def test_plan_lease_claim_heartbeat_recovery_and_expired_cancel(
    session: Session,
) -> None:
    project = project_service.create_project(
        session, actor_id="tester", name="Lease Project"
    )
    plan = plans_service.create_plan(
        session,
        project_id=project.id,
        requested_by="tester",
        objective="lease test",
        max_tasks=2,
        allow_recon_loop=False,
        status="queued",
    )
    session.commit()
    plan_id = plan.id

    claimed = plans_service.claim_next_plan(
        session, worker_id="worker-a", lease_seconds=60
    )
    assert claimed is not None
    assert claimed.id == plan_id
    assert claimed.status == "running"
    assert claimed.claimed_by == "worker-a"
    assert claimed.heartbeat_at is not None
    assert claimed.lease_expires_at is not None
    assert plans_service.claim_next_plan(session, worker_id="worker-b") is None
    assert (
        plans_service.heartbeat_plan(
            session, plan_id=plan_id, worker_id="worker-wrong", lease_seconds=60
        )
        is False
    )
    assert (
        plans_service.heartbeat_plan(
            session, plan_id=plan_id, worker_id="worker-a", lease_seconds=120
        )
        is True
    )

    claimed = plans_service.get_plan(session, plan_id)
    claimed.lease_expires_at = utcnow() - timedelta(seconds=5)
    session.flush()
    session.commit()
    recovered = plans_service.recover_expired_plans(session)
    assert recovered == [plan_id]
    requeued = plans_service.get_plan(session, plan_id)
    assert requeued.status == "queued"
    assert requeued.claimed_by is None
    assert requeued.lease_expires_at is None
    audit = plans_service.list_plans(session, project_id=project.id)
    assert audit
    events = session.scalars(select(AuditEvent)).all()
    assert any(event.action == "plan.requeued" for event in events)

    reclaimed = plans_service.claim_next_plan(
        session, worker_id="worker-b", lease_seconds=60
    )
    assert reclaimed is not None
    assert reclaimed.claimed_by == "worker-b"

    second = plans_service.create_plan(
        session,
        project_id=project.id,
        requested_by="tester",
        objective="expired cancel",
        max_tasks=2,
        allow_recon_loop=False,
        status="queued",
    )
    session.commit()
    second_claimed = plans_service.claim_next_plan(
        session, worker_id="worker-c", lease_seconds=60
    )
    assert second_claimed is not None
    assert second_claimed.id == second.id
    second_claimed = plans_service.get_plan(session, second.id)
    second_claimed.cancel_requested = True
    second_claimed.lease_expires_at = utcnow() - timedelta(seconds=5)
    session.flush()
    session.commit()
    recovered2 = plans_service.recover_expired_plans(session)
    assert second.id in recovered2
    assert plans_service.get_plan(session, second.id).status == "cancelled"


def test_worker_auto_resumes_plan_after_approval(
    client: TestClient, worker: JobWorker, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with lab_server() as (host, port):
        project_id = _setup_loop_project(client, host, port)
        response = client.post(
            f"/api/projects/{project_id}/plans",
            json={
                "objective": "auto resume",
                "max_tasks": 6,
                "allow_recon_loop": True,
            },
        )
        assert response.status_code == 201
        plan = response.json()
        plan_id = plan["id"]
        assert plan["status"] == "awaiting_approval"
        loop_run_id = plan["tasks"][0]["loop_run_id"]
        pending = client.get(
            f"/api/approvals?project_id={project_id}&status=pending"
        ).json()
        approved = client.post(
            f"/api/approvals/{pending[0]['id']}/approve",
            json={"reason": "approved for worker auto resume"},
            headers={"X-Actor-Id": "reviewer1"},
        )
        assert approved.status_code == 200
        queued_plan = client.get(f"/api/plans/{plan_id}").json()
        assert queued_plan["status"] == "queued"
        assert queued_plan["stop_reason"] is None

        assert worker.run_once() is True
        finished = client.get(f"/api/plans/{plan_id}").json()
        assert finished["status"] == "completed"
        assert finished["stop_reason"] == "all_tasks_completed"
        assert finished["claimed_by"] is None
        assert finished["lease_expires_at"] is None
        assert all(task["status"] == "completed" for task in finished["tasks"])
        loop_after = client.get(f"/api/loops/{loop_run_id}").json()
        assert loop_after["status"] == "completed"
        jobs = client.get(f"/api/projects/{project_id}/jobs").json()
        assert {job["method"]: job["status"] for job in jobs} == {
            "http_get": "succeeded",
            "vuln_scan": "succeeded",
        }
        audit = client.get(f"/api/projects/{project_id}/audit").json()
        actions = [event["action"] for event in audit]
        assert "plan.queued" in actions
        assert actions.count("plan.resumed") >= 1
        assert "plan.completed" in actions
        assert worker.run_once() is False


def test_mid_run_plan_cancel_requested_is_honored(
    client: TestClient, worker: JobWorker, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    holder: dict[str, str] = {}

    def slow_analysis(task_type: str, context: AgentContext) -> AgentOutcome:
        plan_id = holder["plan_id"]
        with Session(bind=context.session.get_bind(), expire_on_commit=False) as s:
            plans_service.cancel_plan(s, plan_id=plan_id, actor_id="canceller")
        return AgentOutcome(
            agent_name=task_type,
            run_id=f"fake-{task_type}",
            status="succeeded",
            output_summary={"task_type": task_type},
        )

    monkeypatch.setattr("broski.agents.master._run_analysis_task", slow_analysis)
    project_id = _create_project(client, name="Cancel Mid Run Lab")
    queued = client.post(
        f"/api/projects/{project_id}/plans",
        json={"max_tasks": 2, "background": True},
    )
    assert queued.status_code == 201
    plan_id = queued.json()["id"]
    holder["plan_id"] = plan_id
    assert worker.run_once() is True
    plan = client.get(f"/api/plans/{plan_id}").json()
    assert plan["status"] == "cancelled"
    assert plan["stop_reason"] == "cancelled"
    assert plan["cancel_requested"] is True
    statuses = [task["status"] for task in plan["tasks"]]
    assert statuses[0] == "completed"
    assert statuses[1] == "cancelled"
    audit = client.get(f"/api/projects/{project_id}/audit").json()
    actions = [event["action"] for event in audit]
    assert "plan.cancel_requested" in actions
    assert "plan.cancelled" in actions


def test_pdf_export_and_report_link(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    markdown = "# PDF Test Title\n\n- Finding alpha beta\n\n| A | B |\n| --- | --- |\n| 1 | 2 |\n"
    pdf = markdown_to_pdf(markdown)
    assert pdf.startswith(b"%PDF-1.4")
    assert pdf.rstrip().endswith(b"%%EOF")
    assert b"PDF Test Title" in pdf
    assert b"Finding alpha beta" in pdf

    project_id = _create_project(client, name="PDF Lab")
    report = client.post(
        f"/api/projects/{project_id}/reports",
        json={"report_type": "technical"},
    )
    assert report.status_code == 201
    report_id = report.json()["id"]
    exported = client.get(f"/api/reports/{report_id}/export?format=pdf")
    assert exported.status_code == 200
    assert exported.headers["content-type"].startswith("application/pdf")
    assert "attachment" in exported.headers["content-disposition"]
    assert exported.content.startswith(b"%PDF-1.4")
    assert b"PDF Lab" in exported.content
    assert exported.content.rstrip().endswith(b"%%EOF")
    page = client.get(f"/reports/{report_id}")
    assert f"/api/reports/{report_id}/export?format=pdf" in page.text
    assert "Download PDF" in page.text
