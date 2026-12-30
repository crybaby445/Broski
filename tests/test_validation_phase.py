from __future__ import annotations

import json

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.agents.master import validate_plan_task
from broski.core.config import Settings
from broski.db.models import Finding, utcnow
from broski.domain import inventory as inventory_service
from broski.domain import research as research_service
from broski.domain import validation as validation_service
from broski.domain.evidence import create_evidence


def _seed_validation_project(
    client: TestClient, session: Session, settings: Settings
) -> tuple[str, str]:
    created = client.post("/api/projects", json={"name": "Validation Phase Lab"})
    assert created.status_code == 201
    project_id = created.json()["id"]
    auth = client.put(
        f"/api/projects/{project_id}/authorization",
        json={
            "authorizer": "Jane Doe",
            "approval_reference": "VALIDATE-1",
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
        content=b'{"body_preview":"Apache Tomcat/8.5.19"}',
        data_dir=settings.app.data_dir,
        details={
            "body_preview": "<title>Apache Tomcat/8.5.19</title>",
            "headers": {
                "content-security-policy": "default-src 'self'",
                "x-content-type-options": "nosniff",
                "content-type": "text/html",
            },
        },
    )
    findings = [
        (
            "Missing Permissions-Policy header",
            "Permissions-Policy response header is not set.",
            "a" * 64,
        ),
        (
            "Missing Content-Security-Policy header",
            "Content-Security-Policy header is reported missing by scanner.",
            "b" * 64,
        ),
        (
            "Missing X-Content-Type-Options header",
            "X-Content-Type-Options is reported missing (contradicted by captured header).",
            "c" * 64,
        ),
        (
            "Nikto 999995: PUT method enabled",
            "HTTP method 'PUT' allows clients to save files on the web server.",
            "d" * 64,
        ),
        (
            "Tomcat Manager interface exposed",
            "Nikto found /manager/html and /host-manager/status interfaces.",
            "e" * 64,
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


def test_validation_suite_confirms_refutes_and_inconclusive_items(
    client: TestClient, session: Session, settings: Settings
) -> None:
    project_id, evidence_id = _seed_validation_project(client, session, settings)
    findings = {
        finding.title: finding
        for finding in session.scalars(
            select(Finding).where(Finding.project_id == project_id)
        )
    }
    put_finding = findings["Nikto 999995: PUT method enabled"]
    csp_finding = findings["Missing Content-Security-Policy header"]
    permissions_finding = findings["Missing Permissions-Policy header"]
    cve_2017 = research_service.upsert_research_item(
        session,
        actor_id="researcher",
        project_id=project_id,
        research_type="vulnerability",
        title="Apache Tomcat 8.5.19 affected by CVE-2017-12617",
        summary="Candidate matched service fingerprint to external intel.",
        cve_refs=["CVE-2017-12617"],
        cwe_refs=["CWE-434"],
        severity="high",
        cvss_score=8.1,
        confidence="low",
        known_exploitation="public_poc",
        source="llm:test",
        references=[
            {
                "title": "NVD CVE-2017-12617",
                "url": "https://nvd.nist.gov/vuln/detail/CVE-2017-12617",
            }
        ],
        asset_identifier="10.10.1.13",
        port=8080,
        protocol="tcp",
        service="http",
        product="Apache Tomcat",
        version="8.5.19",
        evidence_ids=[evidence_id],
        finding_ids=[put_finding.id],
        details={
            "knowledge_key": "tomcat-cve-2017-12617",
            "intel_id": "tomcat-cve-2017-12617",
            "llm_generated": True,
        },
    )
    for cve, key, title, severity in (
        (
            "CVE-2025-24813",
            "tomcat-cve-2025-24813",
            "Apache Tomcat 8.5.19 affected by CVE-2025-24813",
            "critical",
        ),
        (
            "CVE-2024-50379",
            "tomcat-cve-2024-50379",
            "Apache Tomcat 8.5.19 affected by CVE-2024-50379",
            "critical",
        ),
        (
            "CVE-2020-1938",
            "tomcat-cve-2020-1938",
            "Apache Tomcat 8.5.19 affected by CVE-2020-1938",
            "high",
        ),
    ):
        research_service.upsert_research_item(
            session,
            actor_id="researcher",
            project_id=project_id,
            research_type="vulnerability",
            title=title,
            summary="Candidate matched service fingerprint to external intel.",
            cve_refs=[cve],
            cwe_refs=["CWE-434"],
            severity=severity,
            confidence="low",
            known_exploitation="public_poc",
            source="llm:test",
            references=[
                {
                    "title": f"NVD {cve}",
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
                }
            ],
            asset_identifier="10.10.1.13",
            port=8080,
            protocol="tcp",
            service="http",
            product="Apache Tomcat",
            version="8.5.19",
            evidence_ids=[evidence_id],
            finding_ids=[],
            details={
                "knowledge_key": key,
                "intel_id": key,
                "llm_generated": True,
            },
        )
    research_service.upsert_research_item(
        session,
        actor_id="researcher",
        project_id=project_id,
        research_type="exposure",
        title="PUT method enabled on Tomcat server",
        summary="Finding indicates HTTP PUT is enabled.",
        cwe_refs=["CWE-434"],
        severity="high",
        confidence="low",
        source="llm:test",
        references=[
            {
                "title": "CWE-434",
                "url": "https://cwe.mitre.org/data/definitions/434.html",
            }
        ],
        asset_identifier="10.10.1.13",
        port=8080,
        protocol="tcp",
        service="http",
        product="Apache Tomcat",
        version="8.5.19",
        evidence_ids=[evidence_id],
        finding_ids=[put_finding.id],
        details={
            "knowledge_key": "http-put-file-write",
            "intel_id": "http-put-file-write",
            "llm_generated": True,
        },
    )
    for header, finding in (
        ("Content-Security-Policy", csp_finding),
        ("Permissions-Policy", permissions_finding),
    ):
        research_service.upsert_research_item(
            session,
            actor_id="researcher",
            project_id=project_id,
            research_type="exposure",
            title=f"Missing {header} header",
            summary=f"Scanner finding reports {header} is missing.",
            confidence="low",
            source="llm:test",
            references=[
                {
                    "title": f"{header} reference",
                    "url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers",
                }
            ],
            asset_identifier="10.10.1.13",
            port=8080,
            protocol="tcp",
            service="http",
            product="Apache Tomcat",
            version="8.5.19",
            evidence_ids=[evidence_id],
            finding_ids=[finding.id],
            details={"llm_generated": True},
        )
    xcto_finding = findings["Missing X-Content-Type-Options header"]
    research_service.upsert_research_item(
        session,
        actor_id="researcher",
        project_id=project_id,
        research_type="exposure",
        title="Missing X-Content-Type-Options header",
        summary="Scanner finding reports X-Content-Type-Options is missing.",
        confidence="low",
        source="llm:test",
        references=[
            {
                "title": "X-Content-Type-Options reference",
                "url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
            }
        ],
        asset_identifier="10.10.1.13",
        port=8080,
        protocol="tcp",
        service="http",
        product="Apache Tomcat",
        version="8.5.19",
        evidence_ids=[evidence_id],
        finding_ids=[xcto_finding.id],
        details={"llm_generated": True},
    )
    research_service.upsert_research_item(
        session,
        actor_id="researcher",
        project_id=project_id,
        research_type="exploitation",
        title="Exploitation context: CVE-2017-12617",
        summary="Public exploitation context requires operator-approved validation.",
        cve_refs=["CVE-2017-12617"],
        cwe_refs=["CWE-434"],
        severity="high",
        confidence="low",
        known_exploitation="public_poc",
        source="llm:test",
        references=[
            {
                "title": "NVD CVE-2017-12617",
                "url": "https://nvd.nist.gov/vuln/detail/CVE-2017-12617",
            }
        ],
        asset_identifier="10.10.1.13",
        port=8080,
        protocol="tcp",
        service="http",
        product="Apache Tomcat",
        version="8.5.19",
        evidence_ids=[evidence_id],
        finding_ids=[put_finding.id],
        details={
            "knowledge_key": "tomcat-cve-2017-12617",
            "intel_id": "tomcat-cve-2017-12617",
            "llm_generated": True,
            "related_research_item_id": cve_2017.id,
        },
    )
    session.commit()
    research_items = client.get(
        f"/api/projects/{project_id}/research/items"
    ).json()
    assert research_items

    suite = client.post(
        f"/api/projects/{project_id}/validation/run",
        headers={"X-Actor-Id": "validator"},
    )
    assert suite.status_code == 200
    body = suite.json()
    assert body["project_id"] == project_id
    assert body["status"] == "succeeded"
    assert set(body["agents"]) == {
        "validation_intake",
        "validation_evidence",
        "validation_precondition",
        "validation_qa",
        "validation_strategy",
    }
    assert len(body["agent_run_ids"]) == 5
    assert body["research_item_count"] == len(research_items)
    assert body["record_count"] == len(research_items)
    assert body["confirmed_count"] >= 3
    assert body["refuted_count"] >= 2
    assert body["inconclusive_count"] >= 3
    assert len(body["record_ids"]) == len(research_items)

    records = client.get(
        f"/api/projects/{project_id}/validation/records"
    ).json()
    assert len(records) == len(research_items)
    updated_research_items = client.get(
        f"/api/projects/{project_id}/research/items"
    ).json()
    research_by_id = {item["id"]: item for item in updated_research_items}
    record_by_research = {record["research_item_id"]: record for record in records}

    put_research = next(
        item
        for item in research_items
        if item["research_type"] == "exposure" and "PUT method" in item["title"]
    )
    put_record = record_by_research[put_research["id"]]
    assert put_record["verdict"] == "confirmed"
    assert put_record["confidence"] == "high"
    assert evidence_id in put_record["evidence_ids"]
    assert put_record["finding_ids"]
    assert put_record["details"]["precondition_checks"]

    cve_research = next(
        item for item in research_items if "CVE-2017-12617" in item["cve_refs"]
    )
    cve_record = record_by_research[cve_research["id"]]
    assert cve_record["verdict"] == "confirmed"
    assert cve_record["confidence"] == "high"
    assert any(
        check["name"] == "http_put_enabled" and check["met"] is True
        for check in cve_record["details"].get("precondition_checks", [])
    )
    assert (
        research_by_id[cve_research["id"]]["details"]["validation_result"]["verdict"]
        == "confirmed"
    )
    validation_findings = [
        finding
        for finding in client.get(f"/api/projects/{project_id}/findings").json()
        if finding["source"] == "validation"
    ]
    assert validation_findings
    assert any("CVE-2017-12617" in finding["cve_refs"] for finding in validation_findings)
    assert any(
        finding["id"] in cve_record["finding_ids"]
        for finding in validation_findings
        if "CVE-2017-12617" in finding["cve_refs"]
    )

    csp_research = next(
        item
        for item in research_items
        if item["research_type"] == "exposure"
        and "Content-Security-Policy" in item["title"]
    )
    csp_record = record_by_research[csp_research["id"]]
    assert csp_record["verdict"] == "refuted"
    assert evidence_id in csp_record["evidence_ids"]
    assert "headers" in csp_record["rationale"].lower()

    xcto_research = next(
        item
        for item in research_items
        if item["research_type"] == "exposure"
        and "X-Content-Type-Options" in item["title"]
    )
    assert record_by_research[xcto_research["id"]]["verdict"] == "refuted"

    permissions_research = next(
        item
        for item in research_items
        if item["research_type"] == "exposure"
        and "Permissions-Policy" in item["title"]
    )
    assert record_by_research[permissions_research["id"]]["verdict"] == "confirmed"

    ghostcat_research = next(
        item for item in research_items if "CVE-2020-1938" in item["cve_refs"]
    )
    ghostcat_record = record_by_research[ghostcat_research["id"]]
    assert ghostcat_record["verdict"] == "inconclusive"
    assert any(
        check["name"] == "ajp_connector" and check["met"] is False
        for check in ghostcat_record["details"].get("precondition_checks", [])
    )

    exploitation_research = next(
        item
        for item in research_items
        if item["research_type"] == "exploitation"
        and "CVE-2017-12617" in item["cve_refs"]
    )
    assert record_by_research[exploitation_research["id"]]["verdict"] == "confirmed"

    detail = client.get(f"/api/validation/{put_record['id']}")
    assert detail.status_code == 200
    assert detail.json()["id"] == put_record["id"]

    overview = client.get(f"/api/projects/{project_id}/validation")
    assert overview.status_code == 200
    overview_body = overview.json()
    assert overview_body["record_count"] == len(research_items)
    assert overview_body["by_verdict"]["confirmed"] == body["confirmed_count"]

    stored_records = validation_service.list_validation_records(
        session, project_id=project_id
    )
    assert len(stored_records) == len(research_items)
    stored_items = research_service.list_research_items(
        session, project_id=project_id
    )
    assert any(item.validation_status == "supported" for item in stored_items)
    assert any(item.validation_status == "rejected" for item in stored_items)
    assert any(item.validation_status == "needs_review" for item in stored_items)

    page = client.get(f"/projects/{project_id}")
    assert page.status_code == 200
    assert "Run validation agents" in page.text
    assert "Validation records" in page.text
    assert f'href="/validation/{put_record["id"]}"' in page.text

    global_validation = client.get("/validation")
    assert global_validation.status_code == 200
    assert "Validation" in global_validation.text
    assert f'href="/validation/{put_record["id"]}"' in global_validation.text

    validation_page = client.get(f"/validation/{put_record['id']}")
    assert validation_page.status_code == 200
    assert "Validation rationale" in validation_page.text
    assert "Precondition checks" in validation_page.text
    assert put_record["rationale"] in validation_page.text

    research_page = client.get(f"/research/{cve_research['id']}")
    assert research_page.status_code == 200
    assert "Validation result" in research_page.text
    assert "confirmed" in research_page.text
    assert f'href="/validation/{cve_record["id"]}"' in research_page.text

    report = client.post(
        f"/api/projects/{project_id}/reports",
        json={"report_type": "technical"},
    )
    assert report.status_code == 201
    markdown = report.json()["markdown_content"]
    assert "## Validation summary" in markdown
    assert "confirmed" in markdown
    assert "refuted" in markdown

    ui_run = client.post(
        f"/ui/projects/{project_id}/validation/run", follow_redirects=False
    )
    assert ui_run.status_code == 303
    assert ui_run.headers["location"] == f"/projects/{project_id}#validation"

    assert validate_plan_task("validation_suite", {}) == {}
    catalog = {
        item["task_type"] for item in client.get("/api/plan-task-types").json()
    }
    assert {
        "validation_suite",
        "validation_evidence",
        "validation_strategy",
    }.issubset(catalog)


def test_put_signal_parses_comma_space_allow_header() -> None:
    from broski.domain.validation_rules import _put_signal

    dossier = {
        "fingerprint_texts": ["Apache Tomcat/8.5.19"],
        "evidence": [
            {
                "id": "evidence-1",
                "details_preview": json.dumps(
                    {"headers": {"allow": "GET, HEAD, POST, PUT, DELETE, OPTIONS"}}
                ),
            }
        ],
    }
    assert _put_signal(dossier) == ("present", [], ["evidence-1"])
