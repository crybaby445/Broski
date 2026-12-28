from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi import FastAPI
from fastapi.testclient import TestClient

from broski.agents.providers import LLMMessage, LLMProvider, LLMResponse
from broski.agents.skills import (
    SkillError,
    active_skills,
    build_system_prompt,
    get_skill,
    list_skill_summaries,
)
from broski.api.app import create_app
from broski.api.deps import get_llm_provider
from broski.core.config import Settings, SkillsSettings

BUILTIN_SKILL_IDS = {
    "evidence-validation",
    "recon-inventory",
    "recon-loop-planning",
    "risk-analysis",
    "vuln-triage",
}


def _manifest(skill_id: str, **overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": skill_id,
        "version": "1.0.0",
        "title": "Test Skill",
        "description": "A test skill methodology",
        "applies_to": ["recon"],
        "methodology": "SKILL.md",
    }
    data.update(overrides)
    return data


def _write_skill(
    root: Path,
    folder: str,
    manifest: dict[str, Any],
    methodology: str | None = "Use only supplied evidence.",
) -> None:
    directory = root / folder
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "manifest.yaml").write_text(
        yaml.safe_dump(manifest), encoding="utf-8"
    )
    if methodology is not None:
        (directory / "SKILL.md").write_text(methodology, encoding="utf-8")


class CapturingProvider(LLMProvider):
    name = "capture"
    model = "capture-model"

    def __init__(self) -> None:
        self.systems: list[str] = []

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        system_text = system or ""
        self.systems.append(system_text)
        if "Vulnerability Intelligence" in system_text:
            payload = json.loads(messages[0].content)
            findings = payload.get("findings", [])
            text = json.dumps(
                {
                    "findings": [
                        {
                            "id": item["id"],
                            "summary": "captured summary",
                            "likely_false_positive": False,
                            "false_positive_reason": None,
                        }
                        for item in findings
                    ]
                }
            )
        elif "Risk Analysis" in system_text:
            payload = json.loads(messages[0].content)
            findings = payload.get("findings", [])
            text = json.dumps(
                {
                    "findings": [
                        {"id": item["id"], "rationale": "captured rationale"}
                        for item in findings
                    ]
                }
            )
        else:
            text = "Captured recon narrative"
        return LLMResponse(
            text=text,
            provider=self.name,
            model=self.model,
            usage={"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
        )


def _app_with_provider(settings: Settings, provider: LLMProvider) -> FastAPI:
    app = create_app(settings)
    app.dependency_overrides[get_llm_provider] = lambda: provider
    return app


def test_builtin_skills_load_and_render_prompt(settings: Settings) -> None:
    summaries = list_skill_summaries(settings)
    by_id = {summary.id: summary for summary in summaries}
    assert BUILTIN_SKILL_IDS.issubset(by_id)
    assert all(by_id[skill_id].valid for skill_id in BUILTIN_SKILL_IDS)
    assert all(by_id[skill_id].enabled for skill_id in BUILTIN_SKILL_IDS)
    assert by_id["recon-inventory"].applies_to == ["recon"]
    assert by_id["recon-inventory"].version == "1.0.0"
    assert "vuln_scan" in by_id["recon-loop-planning"].allowed_methods

    active = active_skills(settings)
    assert BUILTIN_SKILL_IDS.issubset(active)

    skill = get_skill(settings, "recon-inventory")
    prompt = build_system_prompt("BASE PROMPT", skill)
    assert "BASE PROMPT" in prompt
    assert "recon-inventory" in prompt
    assert "v1.0.0" in prompt
    assert "Reconnaissance Inventory Review" in prompt
    assert "Use the provided inventory" in prompt
    assert "Skills provide methodology only" in prompt
    assert build_system_prompt("BASE ONLY", None) == "BASE ONLY"


def test_skill_validation_and_allowlist(tmp_path: Path) -> None:
    root = tmp_path / "skills"
    _write_skill(root, "alpha", _manifest("alpha"))
    _write_skill(root, "beta", _manifest("beta", applies_to=["risk_analyst"]))
    _write_skill(root, "bad-version", _manifest("bad-version", version="1.0"))
    _write_skill(
        root, "bad-method", _manifest("bad-method", allowed_methods=["shell"])
    )
    _write_skill(
        root, "bad-agent", _manifest("bad-agent", applies_to=["unknown_agent"])
    )
    _write_skill(root, "mismatch", _manifest("other-id"))
    _write_skill(root, "missing-method", _manifest("missing-method"), methodology=None)
    _write_skill(
        root,
        "bad-params",
        _manifest("bad-params", parameters={"type": "string"}),
    )

    settings = Settings(skills=SkillsSettings(dir=str(root)))
    summaries = {summary.id: summary for summary in list_skill_summaries(settings)}
    assert summaries["alpha"].valid is True
    assert summaries["alpha"].enabled is True
    assert summaries["beta"].valid is True
    for invalid_id in (
        "bad-version",
        "bad-method",
        "bad-agent",
        "mismatch",
        "missing-method",
        "bad-params",
    ):
        assert summaries[invalid_id].valid is False
        assert summaries[invalid_id].enabled is False
        assert summaries[invalid_id].error
    assert get_skill(settings, "alpha").manifest.id == "alpha"
    with pytest.raises(SkillError) as exc_info:
        get_skill(settings, "bad-method")
    assert exc_info.value.code == "skill_invalid"
    with pytest.raises(SkillError) as exc_info:
        get_skill(settings, "does-not-exist")
    assert exc_info.value.code == "skill_not_found"

    allowlisted = Settings(skills=SkillsSettings(dir=str(root), enabled=["alpha"]))
    summaries = {summary.id: summary for summary in list_skill_summaries(allowlisted)}
    assert summaries["alpha"].enabled is True
    assert summaries["beta"].valid is True
    assert summaries["beta"].enabled is False
    with pytest.raises(SkillError) as exc_info:
        get_skill(allowlisted, "beta")
    assert exc_info.value.code == "skill_disabled"
    assert set(active_skills(allowlisted)) == {"alpha"}

    ghost_settings = Settings(
        skills=SkillsSettings(dir=str(root), enabled=["alpha", "ghost"])
    )
    ghost_summaries = {s.id: s for s in list_skill_summaries(ghost_settings)}
    assert ghost_summaries["ghost"].valid is False
    assert "not found" in (ghost_summaries["ghost"].error or "")


def test_agent_prompts_and_metadata_include_skills(settings: Settings) -> None:
    provider = CapturingProvider()
    app = _app_with_provider(settings, provider)
    report = (
        b"title,description,severity,cwe,cvss_score,asset,port,protocol,evidence\n"
        b"Skill finding,desc,high,CWE-79,7.5,10.0.0.5,80,tcp,proof\n"
    )
    with TestClient(app) as client:
        created = client.post("/api/projects", json={"name": "Skill Metadata Lab"})
        project_id = created.json()["id"]
        ingest = client.post(
            f"/api/projects/{project_id}/ingest",
            files={"file": ("report.csv", report, "text/csv")},
            headers={"X-Actor-Id": "analyst1"},
        )
        assert ingest.status_code == 200
        assert ingest.json()["analysis"]["status"] == "succeeded"

        assert len(provider.systems) == 3
        recon_prompt = next(
            system for system in provider.systems if "Reconnaissance Intelligence" in system
        )
        vuln_prompt = next(
            system for system in provider.systems if "Vulnerability Intelligence" in system
        )
        risk_prompt = next(
            system for system in provider.systems if "Risk Analysis" in system
        )
        assert "recon-inventory" in recon_prompt
        assert "Reconnaissance Inventory Review" in recon_prompt
        assert "vuln-triage" in vuln_prompt
        assert "Vulnerability Triage" in vuln_prompt
        assert "risk-analysis" in risk_prompt
        assert "Risk Assessment Explanation" in risk_prompt
        assert all("Skills provide methodology only" in system for system in provider.systems)

        runs = client.get(f"/api/projects/{project_id}/agent-runs").json()
        by_agent = {run["agent_name"]: run for run in runs}
        assert by_agent["recon"]["skill_id"] == "recon-inventory"
        assert by_agent["recon"]["skill_version"] == "1.0.0"
        assert by_agent["vuln_analyst"]["skill_id"] == "vuln-triage"
        assert by_agent["vuln_analyst"]["skill_version"] == "1.0.0"
        assert by_agent["evidence_validator"]["skill_id"] == "evidence-validation"
        assert by_agent["risk_analyst"]["skill_id"] == "risk-analysis"
        assert by_agent["orchestrator"]["skill_id"] is None

        audit = client.get(f"/api/projects/{project_id}/audit").json()
        agent_events = [event for event in audit if event["action"] == "agent.run"]
        assert len(agent_events) == 5
        recon_event = next(
            event for event in agent_events if event["details"]["agent_name"] == "recon"
        )
        assert recon_event["details"]["skill_id"] == "recon-inventory"
        assert recon_event["details"]["skill_version"] == "1.0.0"


def test_skills_api_and_dashboard_page(client: TestClient) -> None:
    response = client.get("/api/skills")
    assert response.status_code == 200
    skills = response.json()
    by_id = {item["id"]: item for item in skills}
    assert BUILTIN_SKILL_IDS.issubset(by_id)
    assert by_id["recon-inventory"]["enabled"] is True
    assert by_id["recon-inventory"]["valid"] is True
    assert by_id["recon-inventory"]["version"] == "1.0.0"

    page = client.get("/skills")
    assert page.status_code == 200
    assert "Skills" in page.text
    assert "recon-inventory" in page.text
    assert "recon-loop-planning" in page.text
    assert "1.0.0" in page.text
    assert 'href="/skills"' in client.get("/").text
