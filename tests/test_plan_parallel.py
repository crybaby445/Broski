from __future__ import annotations

import json
import threading
import time
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from broski.agents.base import AgentContext, AgentOutcome
from broski.agents.providers import LLMMessage, LLMProvider, LLMResponse
from broski.api.app import create_app
from broski.api.deps import get_llm_provider
from broski.core.config import PlanSettings, Settings
from broski.tools.worker import JobWorker


class FakePlannerProvider(LLMProvider):
    name = "fake-planner"
    model = "fake-planner-model"

    def __init__(self, tasks: Any, *, invalid_json: bool = False) -> None:
        self.tasks = tasks
        self.invalid_json = invalid_json
        self.systems: list[str] = []

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        self.systems.append(system or "")
        if "Master Assessment Orchestrator" in (system or ""):
            text = "not-json" if self.invalid_json else json.dumps({"tasks": self.tasks})
        else:
            text = "OK"
        return LLMResponse(
            text=text,
            provider=self.name,
            model=self.model,
            usage={"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        )


def _app_with_provider(settings: Settings, provider: LLMProvider) -> FastAPI:
    app = create_app(settings)
    app.dependency_overrides[get_llm_provider] = lambda: provider
    return app


def _create_project(client: TestClient, name: str = "Background Plan Lab") -> str:
    created = client.post("/api/projects", json={"name": name})
    assert created.status_code == 201
    project_id: str = created.json()["id"]
    return project_id


def _install_slow_analysis(monkeypatch: pytest.MonkeyPatch) -> Any:
    state = {"active": 0, "max_active": 0, "counter": 0}
    lock = threading.Lock()

    def slow_run_analysis(
        task_type: str, context: AgentContext
    ) -> AgentOutcome:
        with lock:
            state["active"] += 1
            state["max_active"] = max(state["max_active"], state["active"])
            state["counter"] += 1
            run_number = state["counter"]
        try:
            time.sleep(0.12)
            return AgentOutcome(
                agent_name=task_type,
                run_id=f"fake-{task_type}-{run_number}",
                status="succeeded",
                output_summary={"task_type": task_type, "ok": True},
            )
        finally:
            with lock:
                state["active"] -= 1

    monkeypatch.setattr(
        "broski.agents.master._run_analysis_task", slow_run_analysis
    )
    return state


def test_background_plan_runs_via_worker_and_queued_cancel(
    client: TestClient, worker: JobWorker, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    project_id = _create_project(client, name="Worker Plan Lab")
    queued = client.post(
        f"/api/projects/{project_id}/plans",
        json={"objective": "Background analysis", "max_tasks": 5, "background": True},
        headers={"X-Actor-Id": "scheduler"},
    )
    assert queued.status_code == 201
    plan = queued.json()
    plan_id = plan["id"]
    assert plan["status"] == "queued"
    assert plan["tasks"] == []
    assert plan["result_summary"] == {}

    assert worker.run_once() is True
    finished = client.get(f"/api/plans/{plan_id}").json()
    assert finished["status"] == "completed"
    assert finished["stop_reason"] == "all_tasks_completed"
    assert [task["task_type"] for task in finished["tasks"]] == [
        "analysis_recon",
        "analysis_vuln",
        "analysis_evidence",
        "analysis_risk",
        "report_generate",
    ]
    assert all(task["status"] == "completed" for task in finished["tasks"])
    assert finished["tasks"][-1]["report_id"]
    report = client.get(f"/api/reports/{finished['tasks'][-1]['report_id']}").json()
    assert report["status"] == "draft"
    audit = client.get(f"/api/projects/{project_id}/audit").json()
    actions = [event["action"] for event in audit]
    assert "plan.created" in actions
    assert "plan.started" in actions
    assert "plan.completed" in actions
    assert worker.run_once() is False

    cancel_queued = client.post(
        f"/api/projects/{project_id}/plans",
        json={"max_tasks": 2, "background": True},
    )
    assert cancel_queued.status_code == 201
    cancel_plan_id = cancel_queued.json()["id"]
    assert cancel_queued.json()["status"] == "queued"
    cancelled = client.post(f"/api/plans/{cancel_plan_id}/cancel")
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"
    assert worker.run_once() is False
    resume = client.post(f"/api/plans/{cancel_plan_id}/resume")
    assert resume.status_code == 409
    assert resume.json()["code"] == "plan_not_resumable"


def test_dag_parallel_ready_tasks_respect_concurrency_limit(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    planner_tasks = [
        {"task_type": "analysis_recon", "parameters": {}, "depends_on": []},
        {"task_type": "analysis_vuln", "parameters": {}, "depends_on": []},
        {"task_type": "analysis_evidence", "parameters": {}, "depends_on": []},
        {
            "task_type": "report_generate",
            "parameters": {"report_type": "technical"},
            "depends_on": [1, 2, 3],
        },
    ]
    provider = FakePlannerProvider(planner_tasks)
    test_settings = settings.model_copy(
        update={"plans": PlanSettings(max_concurrent_tasks=2)}
    )
    state = _install_slow_analysis(monkeypatch)
    app = _app_with_provider(test_settings, provider)
    with TestClient(app) as client:
        project_id = _create_project(client, name="Parallel DAG Lab")
        response = client.post(
            f"/api/projects/{project_id}/plans",
            json={"objective": "Parallel analysis", "max_tasks": 4},
        )
        assert response.status_code == 201
        plan = response.json()
        assert plan["status"] == "completed"
        assert state["max_active"] == 2
        tasks = plan["tasks"]
        assert [task["task_type"] for task in tasks] == [
            "analysis_recon",
            "analysis_vuln",
            "analysis_evidence",
            "report_generate",
        ]
        assert all(task["status"] == "completed" for task in tasks)
        assert tasks[0]["depends_on"] == []
        assert tasks[1]["depends_on"] == []
        assert tasks[2]["depends_on"] == []
        assert set(tasks[3]["depends_on"]) == {
            tasks[0]["id"],
            tasks[1]["id"],
            tasks[2]["id"],
        }
        report_id = tasks[3]["report_id"]
        assert client.get(f"/api/reports/{report_id}").json()["status"] == "draft"
        master_system = next(
            system for system in provider.systems if "Master Assessment Orchestrator" in system
        )
        assert "depends_on" in master_system
        assert "assessment-orchestration" in master_system


def test_project_concurrency_restriction_caps_parallel_tasks(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    planner_tasks = [
        {"task_type": "analysis_recon", "parameters": {}, "depends_on": []},
        {"task_type": "analysis_vuln", "parameters": {}, "depends_on": []},
        {"task_type": "analysis_risk", "parameters": {}, "depends_on": [1, 2]},
    ]
    provider = FakePlannerProvider(planner_tasks)
    test_settings = settings.model_copy(
        update={"plans": PlanSettings(max_concurrent_tasks=4)}
    )
    state = _install_slow_analysis(monkeypatch)
    app = _app_with_provider(test_settings, provider)
    with TestClient(app) as client:
        created = client.post(
            "/api/projects",
            json={
                "name": "Capped Plan Lab",
                "restrictions": {"max_concurrent_plan_tasks": 1},
            },
        )
        assert created.status_code == 201
        project_id = created.json()["id"]
        response = client.post(
            f"/api/projects/{project_id}/plans",
            json={"objective": "Capped", "max_tasks": 3},
        )
        assert response.status_code == 201
        plan = response.json()
        assert plan["status"] == "completed"
        assert state["max_active"] == 1
        assert all(task["status"] == "completed" for task in plan["tasks"])


def test_invalid_dag_dependency_falls_back_deterministically(
    settings: Settings,
) -> None:
    planner_tasks = [
        {"task_type": "analysis_recon", "parameters": {}, "depends_on": [1]}
    ]
    provider = FakePlannerProvider(planner_tasks)
    app = _app_with_provider(settings, provider)
    with TestClient(app) as client:
        project_id = _create_project(client, name="Invalid DAG Lab")
        response = client.post(
            f"/api/projects/{project_id}/plans", json={"max_tasks": 2}
        )
        assert response.status_code == 201
        plan = response.json()
        assert plan["status"] == "completed"
        assert [task["task_type"] for task in plan["tasks"]] == [
            "analysis_recon",
            "analysis_vuln",
        ]
        assert plan["result_summary"]["planner_mode"] == "deterministic"
        assert any("planner response rejected" in err for err in plan["llm_errors"])
