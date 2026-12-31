from __future__ import annotations

from broski.core.config import ValidationProbeSettings
from broski.domain.validation_probes import safe_nuclei_parameters, validation_probes_enabled


def test_safe_nuclei_parameters_filter_intrusive_tags_and_severity() -> None:
    settings = ValidationProbeSettings(
        enabled=True,
        nuclei_tags=["cve", "fuzz", "headers", "bruteforce"],
        nuclei_severity=["high", "critical", "invalid"],
    )
    params = safe_nuclei_parameters(settings)
    assert params == {"tags": ["cve", "headers"], "severity": ["high", "critical"]}
    assert validation_probes_enabled(settings) is True


def test_validation_evidence_agent_uses_nuclei_validate_probe(
    settings: object, monkeypatch: object
) -> None:
    from types import SimpleNamespace

    from broski.agents.base import AgentContext
    from broski.agents.validation_specialists import ValidationEvidenceAgent
    from broski.core.config import Settings
    from broski.db.session import create_db_engine, create_session_factory, init_db
    from broski.domain import projects as project_service
    from broski.domain import research as research_service

    resolved: Settings = settings  # type: ignore[assignment]
    resolved.validation_probes.enabled = True
    engine = create_db_engine(resolved)
    init_db(engine)
    factory = create_session_factory(engine)
    with factory() as session:
        project = project_service.create_project(session, actor_id="tester", name="Probe Lab")
        research_service.upsert_research_item(
            session,
            actor_id="tester",
            project_id=project.id,
            research_type="vulnerability",
            title="Tomcat CVE candidate",
            summary="Needs validation",
            cve_refs=["CVE-2025-24813"],
            product="Apache Tomcat",
            version="9.0.97",
            asset_identifier="127.0.0.1",
            port=8080,
            protocol="tcp",
        )
        session.commit()
        calls: list[dict[str, object]] = []

        def fake_submit(session: object, **kwargs: object) -> object:
            calls.append(kwargs)
            return SimpleNamespace(
                id="job-probe-1",
                status="succeeded",
                result_summary={"finding_ids": ["finding-1"], "evidence": [{"id": "evidence-1"}]},
            )

        monkeypatch.setattr("broski.tools.gateway.submit_tool_job", fake_submit)  # type: ignore[attr-defined]
        context = AgentContext(
            session=session,
            settings=resolved,
            project=project,
            actor_id="tester",
            provider=None,
        )
        outcome = ValidationEvidenceAgent().execute(context)
        assert calls and calls[0]["method"] == "nuclei_validate"
        probes = outcome.output_summary.get("validation_probes") or []
        assert any(entry.get("validation_record_id") for entry in probes)
        from broski.domain import validation as validation_service

        records = validation_service.list_validation_records(session, project_id=project.id)
        assert any(
            record.verdict == "confirmed" and record.validation_method == "nuclei_validate"
            for record in records
        )
    engine.dispose()
