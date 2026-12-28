from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from broski.agents.orchestrator import run_project_analysis
from broski.agents.providers import LLMMessage, LLMProvider, LLMResponse
from broski.api.app import create_app
from broski.api.deps import get_llm_provider
from broski.core.config import Settings
from broski.db.models import Finding
from broski.domain import findings as findings_service
from broski.domain import projects as project_service

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class FakeLLMProvider(LLMProvider):
    name = "fake"
    model = "fake-model"

    def __init__(self) -> None:
        self.calls: list[str] = []

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        self.calls.append(system or "")
        system_text = system or ""
        if "Reconnaissance" in system_text:
            text = "Fake recon narrative"
        elif "Vulnerability Intelligence" in system_text:
            payload = json.loads(messages[0].content)
            findings = payload.get("findings", [])
            text = json.dumps(
                {
                    "findings": [
                        {
                            "id": item["id"],
                            "summary": "AI vulnerability summary",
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
                        {"id": item["id"], "rationale": "AI risk rationale"}
                        for item in findings
                    ]
                }
            )
        else:
            text = "OK"
        return LLMResponse(
            text=text,
            provider=self.name,
            model=self.model,
            usage={"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        )


def _app_with_provider(settings: Settings, provider: LLMProvider) -> FastAPI:
    app = create_app(settings)
    app.dependency_overrides[get_llm_provider] = lambda: provider
    return app


def _create_project(client: TestClient) -> str:
    response = client.post("/api/projects", json={"name": "Phase 3 Lab"})
    assert response.status_code == 201
    project_id: str = response.json()["id"]
    return project_id


def test_ingest_csv_pipeline_creates_findings_risk_and_agent_runs(
    settings: Settings,
) -> None:
    provider = FakeLLMProvider()
    app = _app_with_provider(settings, provider)
    report_bytes = (FIXTURES / "phase3_report.csv").read_bytes()
    expected = json.loads((FIXTURES / "phase3_expected.json").read_text(encoding="utf-8"))
    with TestClient(app) as client:
        project_id = _create_project(client)
        response = client.post(
            f"/api/projects/{project_id}/ingest",
            files={"file": ("phase3_report.csv", report_bytes, "text/csv")},
            headers={"X-Actor-Id": "analyst1"},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["report_format"] == "csv"
        assert data["records_total"] == expected["records_total"]
        assert data["findings_created"] == expected["findings_created"]
        assert data["findings_deduplicated"] == expected["findings_deduplicated"]
        assert len(data["finding_ids"]) == expected["unique_findings"]

        analysis = data["analysis"]
        assert analysis["status"] == "succeeded"
        assert analysis["llm_used"] is True
        assert analysis["llm_errors"] == []
        assert analysis["findings_analyzed"] == expected["unique_findings"]
        assert analysis["findings_supported"] == 3
        assert analysis["findings_needs_review"] == 1
        assert analysis["risk_assessments"] == expected["unique_findings"]
        assert "orchestrator" in analysis["agents"]
        assert {"recon", "vuln_analyst", "evidence_validator", "risk_analyst"}.issubset(
            analysis["agents"]
        )

        findings = client.get(f"/api/projects/{project_id}/findings").json()
        assert len(findings) == expected["unique_findings"]
        by_title = {finding["title"]: finding for finding in findings}
        field_checks = 0
        matches = 0
        for exp in expected["findings"]:
            actual = by_title[exp["title"]]
            for field in (
                "severity",
                "cwe",
                "cve_refs",
                "cvss_score",
                "dedupe_count",
                "validation_status",
                "asset_identifier",
                "port",
                "protocol",
                "service",
            ):
                field_checks += 1
                if actual[field] == exp[field]:
                    matches += 1
            assert actual["risk_assessment"] is not None
            field_checks += 1
            if actual["risk_assessment"]["computed_priority"] == exp["computed_priority"]:
                matches += 1
            assert actual["evidence_ids"]
            assert "analysis" in actual["details"]
            assert "ai_analysis" in actual["details"]
            assert actual["risk_assessment"]["llm_rationale"] == "AI risk rationale"
        accuracy = matches / field_checks
        assert accuracy >= expected["min_field_accuracy"]
        evidence_completeness = sum(1 for finding in findings if finding["evidence_ids"]) / len(
            findings
        )
        assert evidence_completeness >= expected["min_evidence_completeness"]

        sqli = by_title["SQL Injection in login"]
        assert sqli["dedupe_count"] == 2
        conflict_fields = {conflict["field"] for conflict in sqli["details"]["conflicts"]}
        assert conflict_fields == {"severity", "cvss_score"}
        assert len(sqli["evidence_ids"]) >= 3

        risks = client.get(f"/api/projects/{project_id}/risk-assessments").json()
        assert len(risks) == expected["unique_findings"]
        scores = [risk["computed_score"] for risk in risks]
        assert scores == sorted(scores, reverse=True)
        assert risks[0]["computed_priority"] in ("high", "critical")

        runs = client.get(f"/api/projects/{project_id}/agent-runs").json()
        assert {
            "orchestrator",
            "recon",
            "vuln_analyst",
            "evidence_validator",
            "risk_analyst",
        } == {run["agent_name"] for run in runs}
        assert all(run["status"] == "succeeded" for run in runs)
        vuln_run = next(run for run in runs if run["agent_name"] == "vuln_analyst")
        assert vuln_run["provider"] == "fake"
        assert vuln_run["usage"]["total_tokens"] == 15

        audit = client.get(f"/api/projects/{project_id}/audit").json()
        actions = [event["action"] for event in audit]
        assert "report.ingested" in actions
        assert "finding.created" in actions
        assert "finding.deduplicated" in actions
        assert "analysis.completed" in actions
        ingested = next(event for event in audit if event["action"] == "report.ingested")
        assert ingested["actor_id"] == "analyst1"
        assert ingested["details"]["findings_created"] == expected["findings_created"]
        assert ingested["details"]["findings_deduplicated"] == expected[
            "findings_deduplicated"
        ]


def test_ingest_json_nested_asset_and_dedupe_conflicts(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    project_id = _create_project(client)
    payload = {
        "findings": [
            {
                "title": "SSRF in URL fetcher",
                "description": "Server fetches arbitrary URLs",
                "severity": "high",
                "cwe_id": "CWE-918",
                "cve": "CVE-2025-0001",
                "cvss_score": "9.1",
                "asset": {
                    "identifier": "api.example.com",
                    "criticality": "high",
                    "exposure": "external",
                },
                "port": 443,
                "protocol": "tcp",
                "evidence": "request reached metadata endpoint",
                "business_impact": "high",
            },
            {
                "title": "SSRF in URL fetcher",
                "description": "Duplicate report with higher severity",
                "severity": "critical",
                "cwe": "CWE-918",
                "cve": "CVE-2025-0001",
                "cvss_score": 9.8,
                "asset": {"identifier": "api.example.com"},
                "port": 443,
                "protocol": "tcp",
                "evidence": "second scanner confirmed SSRF",
            },
        ]
    }
    response = client.post(
        f"/api/projects/{project_id}/ingest",
        files={
            "file": (
                "scan.json",
                json.dumps(payload).encode("utf-8"),
                "application/json",
            )
        },
        headers={"X-Actor-Id": "analyst2"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["report_format"] == "json"
    assert data["records_total"] == 2
    assert data["findings_created"] == 1
    assert data["findings_deduplicated"] == 1
    assert data["analysis"]["status"] == "partial"
    assert data["analysis"]["llm_used"] is False
    assert data["analysis"]["llm_errors"]

    findings = client.get(f"/api/projects/{project_id}/findings").json()
    assert len(findings) == 1
    finding = findings[0]
    assert finding["title"] == "SSRF in URL fetcher"
    assert finding["severity"] == "critical"
    assert finding["cwe"] == "CWE-918"
    assert finding["cve_refs"] == ["CVE-2025-0001"]
    assert finding["cvss_score"] == 9.8
    assert finding["asset_identifier"] == "api.example.com"
    assert finding["port"] == 443
    assert finding["dedupe_count"] == 2
    assert finding["validation_status"] == "needs_review"
    conflict_fields = {conflict["field"] for conflict in finding["details"]["conflicts"]}
    assert {"severity", "cvss_score"}.issubset(conflict_fields)
    assert len(finding["evidence_ids"]) == 3
    risk = finding["risk_assessment"]
    assert risk is not None
    assert risk["computed_score"] > 85.0
    assert risk["computed_priority"] == "critical"
    assert risk["llm_rationale"] is None

    assets = client.get(f"/api/projects/{project_id}/assets").json()
    assert len(assets) == 1
    assert assets[0]["details"]["criticality"] == "high"
    assert assets[0]["details"]["exposure"] == "external"


def test_human_validation_endpoints_and_reanalysis_preservation(
    client: TestClient, monkeypatch: Any
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    project_id = _create_project(client)
    report = (
        b"title,description,severity,cwe,cvss_score,asset,port,protocol,evidence\n"
        b"Test finding,desc,high,CWE-79,7.5,10.0.0.5,80,tcp,proof text\n"
    )
    ingest = client.post(
        f"/api/projects/{project_id}/ingest",
        files={"file": ("report.csv", report, "text/csv")},
        headers={"X-Actor-Id": "analyst3"},
    )
    assert ingest.status_code == 200
    finding_id = ingest.json()["finding_ids"][0]
    before = client.get(f"/api/findings/{finding_id}").json()
    assert before["validation_status"] == "supported"
    evidence_id = before["evidence_ids"][0]

    validated = client.post(
        f"/api/findings/{finding_id}/validation",
        json={"validation_status": "verified", "note": "reviewed manually"},
        headers={"X-Actor-Id": "reviewer1"},
    )
    assert validated.status_code == 200
    assert validated.json()["validation_status"] == "verified"
    assert validated.json()["details"]["validation_review"]["actor_id"] == "reviewer1"
    assert validated.json()["details"]["validation_review"]["note"] == "reviewed manually"

    evidence_validated = client.post(
        f"/api/evidence/{evidence_id}/validation",
        json={"validation_status": "verified", "note": "hash checked"},
        headers={"X-Actor-Id": "reviewer1"},
    )
    assert evidence_validated.status_code == 200
    assert evidence_validated.json()["validation_status"] == "verified"

    analyze = client.post(f"/api/projects/{project_id}/analyze")
    assert analyze.status_code == 200
    assert "evidence_validator" in analyze.json()["agents"]
    after = client.get(f"/api/findings/{finding_id}").json()
    assert after["validation_status"] == "verified"
    assert after["details"]["validation_review"]["actor_id"] == "reviewer1"

    evidence_after = client.get(f"/api/projects/{project_id}/evidence").json()
    report_evidence = next(item for item in evidence_after if item["id"] == evidence_id)
    assert report_evidence["validation_status"] == "verified"
    audit = client.get(f"/api/projects/{project_id}/audit").json()
    actions = [event["action"] for event in audit]
    assert "finding.validation_updated" in actions
    assert "evidence.validation_updated" in actions
    assert "analysis.completed" in actions


def test_analysis_flags_finding_without_evidence_as_unverified(
    session: Session, settings: Settings
) -> None:
    project = project_service.create_project(session, actor_id="tester", name="Manual Project")
    finding = Finding(
        project_id=project.id,
        title="Manual finding",
        description="No evidence attached",
        severity="medium",
        cwe="CWE-79",
        cve_refs=[],
        cvss_score=None,
        cvss_vector=None,
        asset_id=None,
        asset_identifier=None,
        port=None,
        protocol=None,
        service=None,
        source="manual",
        source_name=None,
        evidence_ids=[],
        validation_status="unverified",
        dedupe_fingerprint="manual-fingerprint",
        dedupe_count=1,
        details={},
    )
    session.add(finding)
    session.commit()

    summary = run_project_analysis(
        session,
        settings=settings,
        project_id=project.id,
        actor_id="tester",
        provider=None,
    )
    assert summary.status == "partial"
    assert summary.findings_unverified == 1
    stored = findings_service.get_finding(session, finding.id)
    assert stored.validation_status == "unverified"
    assert "No valid evidence" in stored.details["validation_agent"]["reason"]
    assert stored.risk_assessment is not None
    runs = findings_service.list_agent_runs(session, project_id=project.id)
    assert any(run.agent_name == "evidence_validator" for run in runs)


def test_ingest_rejects_invalid_and_empty_reports(client: TestClient) -> None:
    project_id = _create_project(client)
    empty = client.post(
        f"/api/projects/{project_id}/ingest",
        files={"file": ("empty.csv", b"", "text/csv")},
    )
    assert empty.status_code == 422
    assert empty.json()["code"] == "invalid_report_format"

    bad_json = client.post(
        f"/api/projects/{project_id}/ingest",
        files={"file": ("bad.json", b"{not json", "application/json")},
    )
    assert bad_json.status_code == 422
    assert bad_json.json()["code"] == "invalid_report_format"

    missing_fields = client.post(
        f"/api/projects/{project_id}/ingest",
        files={"file": ("unknown.csv", b"foo,bar\n1,2\n", "text/csv")},
    )
    assert missing_fields.status_code == 422
    assert missing_fields.json()["code"] == "invalid_report_record"
    assert client.get(f"/api/projects/{project_id}/findings").json() == []
