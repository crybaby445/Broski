from __future__ import annotations

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DatabaseError
from sqlalchemy.orm import Session

from broski.agents.orchestrator import run_project_analysis
from broski.agents.providers import LLMMessage, LLMProvider, LLMResponse
from broski.core.config import Settings
from broski.core.errors import ValidationError
from broski.domain import projects as project_service
from broski.domain.audit import list_audit_events
from broski.domain.ingestion import MAX_REPORT_BYTES, ingest_report
from broski.domain.reports import markdown_to_html
from broski.tools.base import ToolExecutionError
from broski.tools.runner import run_command


def test_runner_truncates_output_and_enforces_timeout(tmp_path: Path) -> None:
    truncated = run_command(
        [sys.executable, "-c", "print('A' * 5000)"],
        cwd=tmp_path,
        timeout_seconds=5,
        max_output_bytes=100,
    )
    assert truncated.returncode == 0
    assert truncated.output_truncated is True
    assert len(truncated.stdout) == 100

    timed_out = run_command(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        cwd=tmp_path,
        timeout_seconds=0.2,
        max_output_bytes=100,
    )
    assert timed_out.timed_out is True
    assert timed_out.returncode is None


def test_runner_does_not_interpret_shell_metacharacters(tmp_path: Path) -> None:
    marker = tmp_path / "injected"
    arg = f"safe; touch {marker}"
    result = run_command(
        ["/bin/echo", arg],
        cwd=tmp_path,
        timeout_seconds=5,
        max_output_bytes=1024,
    )
    assert result.returncode == 0
    assert arg.encode() in result.stdout
    assert not marker.exists()

    with pytest.raises(ToolExecutionError):
        run_command(
            [str(tmp_path / "does-not-exist")],
            cwd=tmp_path,
            timeout_seconds=1,
            max_output_bytes=1024,
        )


def test_audit_events_are_protected_by_db_triggers(session: Session) -> None:
    project = project_service.create_project(
        session, actor_id="tester", name="Audit Trigger Test"
    )
    before = list_audit_events(session, project_id=project.id)
    assert len(before) == 1

    with pytest.raises(DatabaseError):
        session.execute(text("UPDATE audit_events SET action = 'tampered'"))
        session.commit()
    session.rollback()

    with pytest.raises(DatabaseError):
        session.execute(text("DELETE FROM audit_events"))
        session.commit()
    session.rollback()

    after = list_audit_events(session, project_id=project.id)
    assert len(after) == 1
    assert after[0].action == before[0].action


def test_report_size_limits(session: Session, settings: Settings) -> None:
    project = project_service.create_project(
        session, actor_id="tester", name="Size Limits"
    )
    too_large = b"a" * (MAX_REPORT_BYTES + 1)
    with pytest.raises(ValidationError) as exc_info:
        ingest_report(
            session,
            data_dir=settings.app.data_dir,
            actor_id="tester",
            project_id=project.id,
            filename="huge.csv",
            content=too_large,
        )
    assert exc_info.value.code == "invalid_report_format"

    now = datetime.now(UTC)
    project_service.set_authorization(
        session,
        actor_id="tester",
        project_id=project.id,
        authorizer="Auth",
        approval_reference="REF",
        valid_from=now - timedelta(days=1),
        valid_until=now + timedelta(days=1),
        authorized_targets=["10.0.0.0/24"],
        allowed_methods=["http_get"],
    )
    with pytest.raises(ValidationError) as exc_info:
        project_service.upload_authorization_document(
            session,
            actor_id="tester",
            project_id=project.id,
            data_dir=settings.app.data_dir,
            filename="auth.txt",
            content=b"12345",
            max_size=4,
        )
    assert exc_info.value.code == "invalid_document"


def test_project_step_budget_limits_job_submission(client: TestClient) -> None:
    created = client.post(
        "/api/projects",
        json={"name": "Budget Lab", "restrictions": {"max_steps": 1}},
    )
    assert created.status_code == 201
    project_id = created.json()["id"]
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            "authorizer": "Jane Doe",
            "approval_reference": "ENG-500",
            "valid_from": "2020-01-01T00:00:00Z",
            "valid_until": "2030-01-01T00:00:00Z",
            "authorized_targets": ["127.0.0.1/32"],
            "allowed_methods": ["http_get"],
        },
    )
    assert auth.status_code == 200
    rule = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "allow",
            "target_type": "cidr",
            "target_value": "127.0.0.1/32",
            "protocols": ["tcp"],
            "confirm": True,
        },
    )
    assert rule.status_code == 201

    payload = {
        "method": "http_get",
        "target": "127.0.0.1",
        "port": 80,
        "protocol": "tcp",
    }
    first = client.post(f"/api/projects/{project_id}/jobs", json=payload)
    assert first.status_code == 202
    second = client.post(f"/api/projects/{project_id}/jobs", json=payload)
    assert second.status_code == 403
    assert second.json()["details"]["code"] == "step_budget_exceeded"
    assert len(client.get(f"/api/projects/{project_id}/jobs").json()) == 1
    audit = client.get(f"/api/projects/{project_id}/audit").json()
    assert any(
        event["action"] == "tool.request_denied"
        and event["details"]["code"] == "step_budget_exceeded"
        for event in audit
    )


class _CountingProvider(LLMProvider):
    name = "counting"
    model = "counting-model"

    def __init__(self) -> None:
        self.calls = 0

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        self.calls += 1
        return LLMResponse(
            text="Recon narrative",
            provider=self.name,
            model=self.model,
            usage={"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        )


def test_llm_call_budget_caps_analysis_and_falls_back(
    session: Session, settings: Settings
) -> None:
    project = project_service.create_project(
        session, actor_id="tester", name="LLM Budget"
    )
    report = (
        b"title,description,severity,cwe,cvss_score,asset,port,protocol,evidence\n"
        b"Budget finding,desc,high,CWE-79,7.5,10.0.0.5,80,tcp,proof\n"
    )
    ingest_report(
        session,
        data_dir=settings.app.data_dir,
        actor_id="tester",
        project_id=project.id,
        filename="report.csv",
        content=report,
    )
    budget_settings = settings.model_copy(
        update={
            "llm": settings.llm.model_copy(update={"max_calls_per_analysis": 1})
        }
    )
    provider = _CountingProvider()
    summary = run_project_analysis(
        session,
        settings=budget_settings,
        project_id=project.id,
        actor_id="tester",
        provider=provider,
    )
    assert provider.calls == 1
    assert summary.llm_calls == 1
    assert summary.llm_total_tokens == 15
    assert summary.status == "partial"
    assert any("call budget exceeded" in error for error in summary.llm_errors)
    assert summary.findings_analyzed == 1
    assert summary.risk_assessments == 1


def test_llm_config_endpoint_never_exposes_key_value(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", "super-secret-key-value")
    response = client.get("/api/config/llm")
    assert response.status_code == 200
    data = response.json()
    assert data["provider"] == "deepseek"
    assert data["model"] == "deepseek-chat"
    assert data["api_key_env"] == "DEEPSEEK_API_KEY"
    assert data["api_key_present"] is True
    assert data["max_calls_per_analysis"] == 8
    assert data["max_total_tokens_per_analysis"] == 20000
    assert "super-secret-key-value" not in response.text


def test_markdown_renderer_escapes_raw_html() -> None:
    rendered = markdown_to_html(
        "# Heading\n\n<script>alert('xss')</script>\n\n- item"
    )
    assert "<h1>Heading</h1>" in rendered
    assert "&lt;script&gt;" in rendered
    assert "<script>" not in rendered
    assert "<li>item</li>" in rendered
