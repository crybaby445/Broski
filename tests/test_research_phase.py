from __future__ import annotations

import json

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from broski.agents.master import validate_plan_task
from broski.agents.providers import LLMMessage, LLMProvider, LLMResponse
from broski.agents.research_specialists import run_research_analysis_suite
from broski.core.config import Settings
from broski.db.models import Finding, utcnow
from broski.db.session import create_db_engine, create_session_factory, init_db
from broski.domain import inventory as inventory_service
from broski.domain import projects as project_service
from broski.domain import research as research_service
from broski.domain.evidence import create_evidence


def _seed_tomcat_project(
    client: TestClient, session: Session, settings: Settings
) -> tuple[str, str]:
    created = client.post("/api/projects", json={"name": "Research Phase Lab"})
    assert created.status_code == 201
    project_id = created.json()["id"]
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            "authorizer": "Jane Doe",
            "approval_reference": "RESEARCH-1",
            "authorized_targets": ["10.10.1.13/32"],
        },
    )
    assert auth.status_code == 200
    rule = client.post(
        f"/api/projects/{project_id}/scope-rules",
        json={
            "action": "allow",
            "target_type": "ip",
            "target_value": "10.10.1.13",
            "ports": [8080],
            "protocols": ["tcp"],
            "confirm": True,
        },
    )
    assert rule.status_code == 201
    asset = inventory_service.upsert_asset(
        session,
        project_id=project_id,
        identifier="10.10.1.13",
        kind="ip",
        details={"resolved_ips": ["10.10.1.13"]},
    )
    inventory_service.upsert_service(
        session,
        project_id=project_id,
        asset_id=asset.id,
        port=8080,
        protocol="tcp",
        name="http",
        product="Apache Tomcat",
        version="8.5.19",
        details={"status_code": 200},
    )
    evidence = create_evidence(
        session,
        project_id=project_id,
        job_id=None,
        kind="http_response",
        filename="http_get.json",
        content=(
            b'{"body_preview":"Apache Tomcat/8.5.19",'
            b'"headers":{"content-type":"text/html"}}'
        ),
        data_dir=settings.app.data_dir,
        details={
            "body_preview": "<title>Apache Tomcat/8.5.19</title>",
            "headers": {"content-type": "text/html"},
        },
    )
    findings = [
        (
            "Tomcat Manager interface exposed",
            "Nikto found /manager/html, /host-manager/html, /manager/status and "
            "/host-manager/status.",
            "a" * 64,
        ),
        (
            "Nikto 999995: PUT method enabled",
            "HTTP method 'PUT' allows clients to save files on the web server.",
            "b" * 64,
        ),
        (
            "Missing security headers",
            "Missing Content-Security-Policy, X-Content-Type-Options, and "
            "Permissions-Policy headers.",
            "c" * 64,
        ),
        (
            "Tomcat examples exposed",
            "Bundled /examples/jsp/snp/snoop.jsp and /docs/ documentation are reachable.",
            "d" * 64,
        ),
    ]
    for title, description, fingerprint in findings:
        session.add(
            Finding(
                project_id=project_id,
                title=title,
                description=description,
                severity="info",
                asset_id=asset.id,
                asset_identifier="10.10.1.13",
                port=8080,
                protocol="tcp",
                service="http",
                source="live",
                source_name="nikto",
                evidence_ids=[evidence.id],
                validation_status="unverified",
                dedupe_fingerprint=fingerprint,
                details={"finding_test": title},
                created_at=utcnow(),
                updated_at=utcnow(),
            )
        )
    session.commit()
    return project_id, evidence.id


def test_research_suite_cve_exposure_exploitation_api_and_ui(
    client: TestClient, session: Session, settings: Settings
) -> None:
    project_id, evidence_id = _seed_tomcat_project(client, session, settings)

    suite = client.post(f"/api/projects/{project_id}/research/run")
    assert suite.status_code == 200
    body = suite.json()
    assert body["project_id"] == project_id
    assert set(body["agents"]) == {
        "research_intake",
        "research_vuln",
        "research_exposure",
        "research_exploit",
        "research_correlate",
        "research_validate",
    }
    assert len(body["agent_run_ids"]) == 6
    assert body["item_count"] >= 8
    assert body["cve_count"] >= 4
    assert body["llm_used"] is False
    assert body["llm_errors"]

    items = client.get(f"/api/projects/{project_id}/research/items").json()
    by_title = {item["title"]: item for item in items}
    assert any("CVE-2017-12617" in item["cve_refs"] for item in items)
    pwn = next(item for item in items if "CVE-2017-12617" in item["cve_refs"])
    assert pwn["research_type"] == "vulnerability"
    assert pwn["severity"] == "high"
    assert pwn["known_exploitation"] == "public_poc"
    assert evidence_id in pwn["evidence_ids"]
    assert pwn["references"]
    assert pwn["validation_status"] == "supported"
    assert any(item["research_type"] == "exploitation" for item in items)
    assert any("Manager" in title for title in by_title)
    assert any("PUT" in title for title in by_title)
    assert any("example" in title.lower() for title in by_title)
    assert any("Content-Security-Policy" in title for title in by_title)

    detailed = client.get(f"/api/research/{items[0]['id']}")
    assert detailed.status_code == 200
    assert detailed.json()["id"] == items[0]["id"]

    overview = client.get(f"/api/projects/{project_id}/research")
    assert overview.status_code == 200
    overview_body = overview.json()
    assert overview_body["item_count"] == len(items)
    assert overview_body["cve_count"] >= 4

    page = client.get(f"/projects/{project_id}")
    assert page.status_code == 200
    assert "Research intelligence" in page.text
    assert "Run research agents" in page.text
    assert "CVE-2017-12617" in page.text
    assert f'href="/evidence/{evidence_id}"' in page.text
    assert f'href="/research/{pwn["id"]}"' in page.text
    assert 'href="/research"' in page.text

    global_research = client.get("/research")
    assert global_research.status_code == 200
    assert "Research" in global_research.text
    assert "CVE-2017-12617" in global_research.text
    assert f'href="/research/{pwn["id"]}"' in global_research.text

    detail = client.get(f"/research/{pwn['id']}")
    assert detail.status_code == 200
    assert pwn["title"] in detail.text
    assert "Known exploitation" in detail.text
    assert "Validation steps" in detail.text
    assert "Apache Tomcat 8 security page" in detail.text
    assert f'href="/evidence/{evidence_id}"' in detail.text
    assert "Analyst validation" in detail.text

    validated = client.post(
        f"/ui/research/{pwn['id']}/validation",
        data={
            "validation_status": "rejected",
            "note": "Lab review rejected candidate",
            "next": f"/research/{pwn['id']}",
        },
        follow_redirects=False,
    )
    assert validated.status_code == 303
    assert validated.headers["location"] == f"/research/{pwn['id']}"
    refreshed = client.get(f"/research/{pwn['id']}")
    assert "rejected" in refreshed.text
    assert "Lab review rejected candidate" in refreshed.text
    stored = client.get(f"/api/research/{pwn['id']}").json()
    assert stored["validation_status"] == "rejected"
    assert stored["details"]["validation_review"]["note"] == "Lab review rejected candidate"

    ui_run = client.post(
        f"/ui/projects/{project_id}/research/run", follow_redirects=False
    )
    assert ui_run.status_code == 303
    assert ui_run.headers["location"] == f"/projects/{project_id}#research"

    report = client.post(
        f"/api/projects/{project_id}/reports",
        json={"report_type": "technical"},
    )
    assert report.status_code == 201
    markdown = report.json()["markdown_content"]
    assert "## Research intelligence" in markdown
    assert "CVE-2017-12617" in markdown
    assert validate_plan_task("research_suite", {}) == {}
    catalog = {
        item["task_type"] for item in client.get("/api/plan-task-types").json()
    }
    assert {"research_suite", "research_vuln", "research_exploit"}.issubset(catalog)


class _ResearchProvider(LLMProvider):
    name = "fake-research"
    model = "fake-research-model"

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        return LLMResponse(
            text=json.dumps(
                {
                    "narrative": "Structured research narrative",
                    "items": [
                        {
                            "title": "LLM candidate: Tomcat PUT exposure",
                            "research_type": "vulnerability",
                            "summary": "Candidate requires analyst verification.",
                            "cve_refs": ["CVE-2017-12617"],
                            "cwe_refs": ["CWE-434"],
                            "severity": "high",
                            "confidence": "medium",
                            "known_exploitation": "public_poc",
                            "rationale": "Version and PUT exposure suggest a candidate.",
                            "validation_steps": ["Verify version and configuration."],
                            "references": [
                                {
                                    "title": "NVD CVE-2017-12617",
                                    "url": "https://nvd.nist.gov/vuln/detail/CVE-2017-12617",
                                }
                            ],
                        }
                    ],
                }
            ),
            provider=self.name,
            model=self.model,
            usage={"total_tokens": 20},
        )


def test_research_suite_llm_candidates_are_unverified(settings: Settings) -> None:
    engine = create_db_engine(settings)
    init_db(engine)
    factory = create_session_factory(engine)
    with factory() as session:
        project = project_service.create_project(
            session, actor_id="tester", name="Research LLM Lab"
        )
        inventory_service.upsert_asset(
            session,
            project_id=project.id,
            identifier="10.10.1.50",
            kind="ip",
        )
        session.commit()
        summary = run_research_analysis_suite(
            session,
            settings=settings,
            project_id=project.id,
            actor_id="tester",
            provider=_ResearchProvider(),
        )
        assert summary.llm_used is True
        assert summary.item_count >= 1
        items = research_service.list_research_items(session, project_id=project.id)
        llm_items = [item for item in items if (item.source or "").startswith("llm:")]
        assert llm_items
        assert all(item.confidence == "low" for item in llm_items)
        assert all(item.validation_status == "needs_review" for item in llm_items)
        assert all((item.details or {}).get("llm_generated") for item in llm_items)
        outputs = {output["agent"]: output for output in summary.outputs}
        assert outputs["research_vuln"]["llm_narrative"] == "Structured research narrative"
    engine.dispose()
