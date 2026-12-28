#!/usr/bin/env python3
"""Seed an optional local demo project for screenshots and UI exploration."""

from __future__ import annotations

from broski.agents.orchestrator import run_project_analysis
from broski.core.config import ensure_data_dirs, load_settings
from broski.db.session import create_db_engine, create_session_factory, init_db
from broski.domain import ingestion as ingestion_service
from broski.domain import projects as project_service
from broski.domain import reports as reports_service

DEMO_CSV = (
    "title,description,severity,cve_id,cwe,cvss_score,asset,port,protocol,"
    "service,source,evidence,asset_criticality,exposure,business_impact\n"
    "SQL Injection in login,Login form concatenates user input,high,"
    "CVE-2024-12345,CWE-89,8.8,10.10.10.5,443,tcp,https,demo-scanner,"
    "Payload returned SQL error,high,external,high\n"
    "Reflected XSS,Search parameter reflects input,medium,,CWE-79,6.1,"
    "app.demo.local,80,tcp,http,demo-scanner,input reflected unescaped,"
    "medium,external,medium\n"
    "Open SSH service,SSH exposed,low,,,,10.10.10.5,22,tcp,ssh,demo-scanner,"
    "port open,low,internal,low\n"
    "Missing security headers,No CSP or HSTS header,low,,,,10.10.10.5,443,"
    "tcp,https,demo-scanner,headers inspected,high,external,medium\n"
)


def main() -> None:
    settings = load_settings()
    ensure_data_dirs(settings)
    engine = create_db_engine(settings)
    init_db(engine)
    session_factory = create_session_factory(engine)
    with session_factory() as session:
        project = project_service.create_project(
            session,
            actor_id="demo",
            name="Demo Assessment",
            client="Local Lab",
        )
        project_service.set_authorization(
            session,
            actor_id="demo",
            project_id=project.id,
            authorizer="Demo Lab Owner",
            approval_reference="DEMO-AUTH-001",
            authorized_targets=["10.10.10.0/24"],
            allowed_methods=[
                "dns_lookup",
                "http_get",
                "httpx",
                "nmap",
                "dir_enum",
                "ffuf",
                "vuln_scan",
                "nuclei",
            ],
            confirm=True,
        )
        project_service.add_scope_rule(
            session,
            actor_id="demo",
            project_id=project.id,
            action="allow",
            target_type="cidr",
            target_value="10.10.10.0/24",
            ports=[22, 80, 443],
            protocols=["tcp"],
            max_rate_per_second=5.0,
            max_concurrency=2,
            confirm=True,
        )
        ingested = ingestion_service.ingest_report(
            session,
            data_dir=settings.app.data_dir,
            actor_id="demo",
            project_id=project.id,
            filename="demo-scan.csv",
            content=DEMO_CSV.encode("utf-8"),
        )
        analysis = run_project_analysis(
            session,
            settings=settings,
            project_id=project.id,
            actor_id="demo",
            provider=None,
        )
        technical = reports_service.generate_report(
            session,
            actor_id="demo",
            project_id=project.id,
            report_type="technical",
        )
        executive = reports_service.generate_report(
            session,
            actor_id="demo",
            project_id=project.id,
            report_type="executive",
        )
    engine.dispose()
    print(f"Demo project created: {project.id}")
    print(f"Findings created: {ingested.findings_created}")
    print(f"Analysis status: {analysis.status}")
    print(f"Reports: {technical.id}, {executive.id}")
    print(f"Open: http://127.0.0.1:8000/projects/{project.id}")


if __name__ == "__main__":
    main()
