from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from broski.agents.master import _normalize_planned_tasks
from broski.agents.providers.base import LLMMessage, LLMProvider, LLMResponse
from broski.agents.providers.budget import LLMBudgetExceededError
from broski.core.errors import ValidationError
from broski.domain.llm_budget import (
    AssessmentBudgetProvider,
    AssessmentLLMBudget,
    LLMBudgetLedger,
)


class _CountingProvider(LLMProvider):
    name = "counting"
    model = "counting-model"

    def __init__(self, total_tokens: int = 10) -> None:
        self.calls = 0
        self.total_tokens = total_tokens

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        self.calls += 1
        return LLMResponse(
            text="ok",
            provider=self.name,
            model=self.model,
            usage={"total_tokens": self.total_tokens},
        )


def test_assessment_budget_ledger_enforces_total_and_phase_caps() -> None:
    budget = AssessmentLLMBudget(
        max_calls=2,
        max_total_tokens=100,
        phase_max_calls={"recon": 1},
    )
    ledger = LLMBudgetLedger(budget)
    provider = _CountingProvider()
    recon_provider = AssessmentBudgetProvider(provider, ledger, phase="recon")
    planning_provider = AssessmentBudgetProvider(provider, ledger, phase="planning")
    recon_provider.chat([LLMMessage(role="user", content="one")])
    with pytest.raises(LLMBudgetExceededError, match="phase 'recon'"):
        recon_provider.chat([LLMMessage(role="user", content="two")])
    planning_provider.chat([LLMMessage(role="user", content="three")])
    assert ledger.calls == 2
    assert ledger.phase_calls == {"recon": 1, "planning": 1}
    with pytest.raises(LLMBudgetExceededError, match="assessment limit 2"):
        planning_provider.chat([LLMMessage(role="user", content="four")])
    assert provider.calls == 2


def test_assessment_budget_ledger_tracks_initial_usage_and_tokens() -> None:
    ledger = LLMBudgetLedger(
        AssessmentLLMBudget(max_calls=3, max_total_tokens=10),
        initial_calls=1,
        initial_tokens=10,
        initial_phase_calls={"recon": 1},
    )
    provider = AssessmentBudgetProvider(
        _CountingProvider(total_tokens=10), ledger, phase="research"
    )
    with pytest.raises(LLMBudgetExceededError, match="token budget"):
        provider.chat([LLMMessage(role="user", content="x")])
    assert ledger.calls == 1
    assert ledger.total_tokens == 10


def test_unlimited_assessment_budget_requires_confirmation() -> None:
    with pytest.raises(ValidationError) as exc_info:
        AssessmentLLMBudget.from_payload(
            {"max_calls": None, "max_total_tokens": None}
        )
    assert exc_info.value.code == "budget_unlimited_confirmation_required"
    budget = AssessmentLLMBudget.from_payload(
        {
            "max_calls": None,
            "max_total_tokens": 50_000,
            "unlimited_confirmed": True,
        }
    )
    assert budget.max_calls is None
    assert budget.max_total_tokens == 50_000


def test_planned_tasks_prune_agents_covered_by_suites() -> None:
    tasks = _normalize_planned_tasks(
        [
            {"task_type": "recon_intake", "parameters": {}, "depends_on": []},
            {"task_type": "recon_suite", "parameters": {}, "depends_on": [1]},
            {"task_type": "research_intake", "parameters": {}, "depends_on": [2]},
            {"task_type": "research_suite", "parameters": {}, "depends_on": [3]},
            {"task_type": "analysis_recon", "parameters": {}, "depends_on": [2]},
        ],
        max_tasks=8,
        allow_recon_loop=False,
    )
    assert [item["task_type"] for item in tasks] == [
        "recon_suite",
        "research_suite",
        "analysis_recon",
    ]
    assert tasks[0]["depends_on_indexes"] == []
    assert tasks[1]["depends_on_indexes"] == [1]
    assert tasks[2]["depends_on_indexes"] == [1]


def test_assessment_api_llm_budget_snapshot_and_validation(client: TestClient) -> None:
    project = client.post(
        "/api/projects",
        json={
            "name": "Budget Assessment Lab",
            "goal": "Verify per-assessment LLM budget configuration.",
        },
    )
    assert project.status_code == 201
    project_id = project.json()["id"]
    initial = client.get(f"/api/projects/{project_id}/assessments").json()[0]
    assert initial["llm_budget"] is None
    assert initial["llm_calls"] == 0
    assert initial["llm_total_tokens"] == 0

    page = client.get(f"/projects/{project_id}")
    assert page.status_code == 200
    assert "Advanced: LLM budget" in page.text
    assert "assessment_llm_max_calls" in page.text
    assert "assessment_llm_phase_research" in page.text

    created = client.post(
        f"/api/projects/{project_id}/assessments",
        json={
            "start": False,
            "llm_budget": {
                "max_calls": 25,
                "max_total_tokens": 50_000,
                "phase_max_calls": {"recon": 10, "research": 8},
            },
        },
    )
    assert created.status_code == 201
    data = created.json()
    assert data["llm_budget"] == {
        "max_calls": 25,
        "max_total_tokens": 50_000,
        "phase_max_calls": {"recon": 10, "research": 8},
        "unlimited_confirmed": False,
    }
    assert data["config_snapshot"]["llm_budget"] == data["llm_budget"]

    rejected = client.post(
        f"/api/projects/{project_id}/assessments",
        json={
            "start": False,
            "llm_budget": {"max_calls": None, "max_total_tokens": None},
        },
    )
    assert rejected.status_code == 422
    assert rejected.json()["code"] == "budget_unlimited_confirmation_required"

    unlimited = client.post(
        f"/api/projects/{project_id}/assessments",
        json={
            "start": False,
            "llm_budget": {
                "max_calls": None,
                "max_total_tokens": None,
                "unlimited_confirmed": True,
            },
        },
    )
    assert unlimited.status_code == 201
    assert unlimited.json()["llm_budget"]["max_calls"] is None
    assert unlimited.json()["llm_budget"]["unlimited_confirmed"] is True


def test_project_and_assessment_recon_approval_policy_snapshots(
    client: TestClient,
) -> None:
    created = client.post(
        "/api/projects",
        json={
            "name": "Approval Policy Lab",
            "goal": "Verify configurable recon approval policy.",
        },
    )
    assert created.status_code == 201
    project_id = created.json()["id"]
    assert created.json()["default_recon_approval_policy"] == "auto"
    initial = client.get(f"/api/projects/{project_id}/assessments").json()[0]
    assert initial["recon_approval_policy"] == "auto"
    assert initial["config_snapshot"]["recon_approval_policy"] == "auto"

    updated = client.patch(
        f"/api/projects/{project_id}",
        json={"default_recon_approval_policy": "consequential"},
    )
    assert updated.status_code == 200
    assert updated.json()["default_recon_approval_policy"] == "consequential"
    refreshed = client.get(f"/api/projects/{project_id}/assessments").json()[0]
    assert refreshed["recon_approval_policy"] == "consequential"
    assert refreshed["config_snapshot"]["recon_approval_policy"] == "consequential"

    override = client.post(
        f"/api/projects/{project_id}/assessments",
        json={
            "start": False,
            "recon_approval_policy": "active",
            "llm_budget": {"max_calls": 10, "max_total_tokens": 5000},
        },
    )
    assert override.status_code == 201
    assert override.json()["recon_approval_policy"] == "active"
    assert (
        override.json()["config_snapshot"]["recon_approval_policy"] == "active"
    )
    inherited = client.post(
        f"/api/projects/{project_id}/assessments",
        json={"start": False, "llm_budget": {"max_calls": 10, "max_total_tokens": 5000}},
    )
    assert inherited.status_code == 201
    assert inherited.json()["recon_approval_policy"] == "consequential"

    page = client.get(f"/projects/{project_id}")
    assert "Recon/scanner approval policy" in page.text
    assert "assessment_recon_approval_policy" in page.text
    new_page = client.get("/projects/new")
    assert "default_recon_approval_policy" in new_page.text


def test_ui_start_assessment_uses_budget_form_fields(client: TestClient) -> None:
    project = client.post(
        "/api/projects",
        json={
            "name": "Budget UI Lab",
            "goal": "Verify UI budget input parsing.",
        },
    )
    assert project.status_code == 201
    project_id = project.json()["id"]
    started = client.post(
        f"/ui/projects/{project_id}/assessments",
        data={
            "objective": "Budget UI run",
            "max_tasks": "7",
            "llm_max_calls": "18",
            "llm_max_total_tokens": "90000",
            "llm_phase_recon": "7",
            "llm_phase_research": "5",
            "allow_recon_loop": "false",
            "background": "false",
        },
        follow_redirects=False,
    )
    assert started.status_code == 303
    assessment_id = started.headers["location"].rsplit("/", 1)[-1]
    assessment = client.get(f"/api/assessments/{assessment_id}").json()
    assert assessment["llm_budget"] == {
        "max_calls": 18,
        "max_total_tokens": 90_000,
        "phase_max_calls": {"recon": 7, "research": 5},
        "unlimited_confirmed": False,
    }
    page = client.get(f"/assessments/{assessment_id}")
    assert page.status_code == 200
    assert "LLM budget: 18 calls / 90000 tokens" in page.text


def test_ui_start_assessment_rejects_unlimited_without_confirmation(
    client: TestClient,
) -> None:
    project = client.post(
        "/api/projects",
        json={
            "name": "Budget UI Confirm Lab",
            "goal": "Verify unlimited budget confirmation.",
        },
    )
    project_id = project.json()["id"]
    response = client.post(
        f"/ui/projects/{project_id}/assessments",
        data={
            "objective": "Unlimited unconfirmed",
            "max_tasks": "7",
            "llm_max_calls": "40",
            "llm_max_total_tokens": "200000",
            "llm_unlimited": "true",
            "background": "false",
        },
        follow_redirects=False,
    )
    assert response.status_code == 422
    assert "Unlimited LLM budget requires explicit confirmation." in response.text
