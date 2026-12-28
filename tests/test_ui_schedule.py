from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from broski.db.models import utcnow
from broski.domain import plans as plans_service
from broski.tools.worker import JobWorker

FIXTURES = Path(__file__).parent / "fixtures"


def _create_project(client: TestClient, name: str = "Phase 13 Lab") -> str:
    response = client.post("/api/projects", json={"name": name})
    assert response.status_code == 201
    project_id: str = response.json()["id"]
    return project_id


def test_scheduled_plan_waits_until_due(
    client: TestClient,
    session: Session,
    worker: JobWorker,
    monkeypatch: Any,
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    project_id = _create_project(client, name="Scheduled Plan Lab")
    future = datetime.now(UTC) + timedelta(days=1)
    scheduled = client.post(
        f"/api/projects/{project_id}/plans",
        json={
            "objective": "scheduled assessment",
            "max_tasks": 2,
            "scheduled_for": future.isoformat(),
        },
    )
    assert scheduled.status_code == 201
    plan = scheduled.json()
    plan_id = plan["id"]
    assert plan["status"] == "queued"
    assert plan["scheduled_for"] is not None
    assert plan["tasks"] == []
    assert "scheduled_for" in client.get(f"/api/plans/{plan_id}").json()

    detail = client.get(f"/projects/{project_id}")
    assert detail.status_code == 200
    assert 'name="scheduled_for"' in detail.text
    assert "Scheduled" in detail.text
    assert plan_id[:8] in detail.text

    assert worker.run_once() is False
    stored = plans_service.get_plan(session, plan_id)
    assert stored.status == "queued"
    assert stored.scheduled_for is not None

    stored.scheduled_for = utcnow() - timedelta(minutes=1)
    session.commit()
    assert worker.run_once() is True

    finished = client.get(f"/api/plans/{plan_id}").json()
    assert finished["status"] == "completed"
    assert finished["stop_reason"] == "all_tasks_completed"
    assert finished["tasks"]
    assert all(task["status"] == "completed" for task in finished["tasks"])
    audit = client.get(f"/api/projects/{project_id}/audit").json()
    actions = [event["action"] for event in audit]
    assert "plan.scheduled" in actions
    assert "plan.started" in actions
    assert "plan.completed" in actions


def test_project_summary_live_hash_tracks_active_work(
    client: TestClient, worker: JobWorker, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    project_id = _create_project(client, name="Summary Lab")
    first = client.get(f"/api/projects/{project_id}/summary")
    assert first.status_code == 200
    summary = first.json()
    assert summary["project_id"] == project_id
    assert summary["active"] is False
    assert summary["pending_approvals"] == 0
    assert summary["assets"] == 0
    assert summary["findings"] == 0
    assert len(summary["state_hash"]) == 64
    repeat = client.get(f"/api/projects/{project_id}/summary").json()
    assert repeat["state_hash"] == summary["state_hash"]

    queued = client.post(
        f"/api/projects/{project_id}/plans",
        json={"max_tasks": 2, "background": True},
    )
    assert queued.status_code == 201
    active_summary = client.get(f"/api/projects/{project_id}/summary").json()
    assert active_summary["active"] is True
    assert active_summary["plans_by_status"]["queued"] == 1
    assert active_summary["state_hash"] != summary["state_hash"]

    assert worker.run_once() is True
    finished_summary = client.get(f"/api/projects/{project_id}/summary").json()
    assert finished_summary["active"] is False
    assert finished_summary["plans_by_status"]["completed"] == 1
    assert finished_summary["state_hash"] != active_summary["state_hash"]
    assert client.get("/api/projects/missing/summary").status_code == 404


def test_dashboard_filters_chart_and_live_polling(client: TestClient) -> None:
    script = client.get("/static/app.js")
    assert script.status_code == 200
    assert "javascript" in script.headers["content-type"]
    assert "data-filter-row" in script.text
    assert "/summary" in script.text
    assert "setInterval" in script.text
    assert "DOMContentLoaded" in script.text

    css = client.get("/static/app.css")
    assert ".bar-chart" in css.text
    assert ".filter-bar" in css.text
    assert ".live-badge" in css.text

    project_id = _create_project(client, name="UI Polish Lab")
    report_bytes = (FIXTURES / "phase3_report.csv").read_bytes()
    ingest = client.post(
        f"/api/projects/{project_id}/ingest",
        files={"file": ("phase3_report.csv", report_bytes, "text/csv")},
    )
    assert ingest.status_code == 200

    detail = client.get(f"/projects/{project_id}")
    assert detail.status_code == 200
    assert "/static/app.js" in detail.text
    assert f'data-live-project="{project_id}"' in detail.text
    assert "data-live-indicator" in detail.text
    assert 'data-filter-input="findings"' in detail.text
    assert 'data-filter-status="findings"' in detail.text
    assert 'data-filter-row="findings"' in detail.text
    assert 'data-filter-input="evidence"' in detail.text
    assert 'data-filter-row="evidence"' in detail.text
    assert "bar-chart" in detail.text
    assert "bar-fill" in detail.text
    assert 'name="scheduled_for"' in detail.text

    summary = client.get(f"/api/projects/{project_id}/summary").json()
    assert summary["findings"] == 4
    assert summary["evidence"] >= 1
    assert summary["priority_counts"]
    assert summary["active"] is False
