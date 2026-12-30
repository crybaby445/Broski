from __future__ import annotations

import json
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from broski.agents.capability_supervisor import (
    create_goal_campaign,
    run_capability_supervisor,
)
from broski.agents.providers.base import LLMMessage, LLMProvider, LLMResponse
from broski.agents.runtime import run_agent_session
from broski.api.app import create_app
from broski.api.deps import get_llm_provider
from broski.core.config import Settings
from broski.domain import acl
from broski.domain import agent_blackboard as blackboard_service
from broski.domain import agent_campaigns as campaigns_service
from broski.domain import findings as findings_service
from broski.domain import ingestion as ingestion_service
from broski.domain import inventory as inventory_service
from broski.domain import projects as project_service
from broski.domain.agent_trace import (
    agent_session_trace,
    campaign_approvals,
    campaign_audit_events,
    campaign_budget_trace,
    campaign_trace,
    provenance_graph,
)


class ScriptedProvider(LLMProvider):
    name = "scripted-obs"
    model = "scripted-obs-model"

    def __init__(self, responses: list[dict[str, Any] | str]) -> None:
        self._responses = list(responses)
        self.calls = 0

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        self.calls += 1
        if not self._responses:
            raise AssertionError("provider called more times than scripted")
        item = self._responses.pop(0)
        text = item if isinstance(item, str) else json.dumps(item)
        return LLMResponse(
            text=text,
            provider=self.name,
            model=self.model,
            usage={"total_tokens": 9},
        )


class ObservablePipelineProvider(LLMProvider):
    name = "observable-pipeline"
    model = "observable-pipeline-model"

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        system: str | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        payload = json.loads(messages[0].content)
        recent = payload.get("recent_actions", [])
        state = payload["campaign"]["state"]
        last = recent[-1] if recent else None
        if last is None:
            action: dict[str, Any] = {
                "action_type": "delegate",
                "target_agent_id": "recon_agent",
                "goal": "Recon for observability",
                "correlation_id": "obs-recon",
            }
        elif (
            last.get("action_type") == "delegate"
            and last.get("status") == "succeeded"
        ):
            action = {
                "action_type": "await_result",
                "correlation_id": (last.get("request") or {}).get("correlation_id"),
            }
        elif (
            last.get("action_type") == "await_result"
            and last.get("status") == "succeeded"
        ):
            handoff = (last.get("result") or {}).get("payload") or {}
            if handoff.get("kind") == "recon_summary":
                action = {
                    "action_type": "delegate",
                    "target_agent_id": "analysis_agent",
                    "goal": "Analyze findings for observability",
                    "correlation_id": "obs-analysis",
                }
            else:
                action = {
                    "action_type": "update_campaign_state",
                    "updates": {
                        "completed_capabilities": list(
                            dict.fromkeys(
                                [
                                    *(state.get("completed_capabilities") or []),
                                    "recon_agent",
                                    "analysis_agent",
                                ]
                            )
                        ),
                        "gaps": [],
                    },
                }
        elif (
            last.get("action_type") == "update_campaign_state"
            and last.get("status") == "succeeded"
        ):
            action = {
                "action_type": "finish",
                "outcome": "completed",
                "reason": "objective_satisfied",
                "summary": "Observable pipeline complete.",
            }
        else:
            action = {
                "action_type": "finish",
                "outcome": "completed",
                "reason": "objective_satisfied",
                "summary": "Fallback finish.",
            }
        return LLMResponse(
            text=json.dumps(action),
            provider=self.name,
            model=self.model,
            usage={"total_tokens": 5},
        )


def _project(session: Session, name: str, *, auth: bool = False) -> str:
    project = project_service.create_project(
        session,
        actor_id="tester",
        name=name,
        default_recon_approval_policy="consequential",
    )
    session.commit()
    if auth:
        project_service.set_authorization(
            session,
            actor_id="tester",
            project_id=project.id,
            authorizer="Jane Doe",
            approval_reference="OBS-1",
            authorized_targets=["127.0.0.1/32"],
        )
        project_service.add_scope_rule(
            session,
            actor_id="tester",
            project_id=project.id,
            action="allow",
            target_type="ip",
            target_value="127.0.0.1",
            ports=[80],
            protocols=["tcp"],
            methods=["vuln_scan"],
            confirm=True,
        )
    return project.id


def _seed_observable_project(
    session: Session, settings: Settings, name: str
) -> tuple[str, list[str], str]:
    project_id = _project(session, name)
    asset = inventory_service.upsert_asset(
        session,
        project_id=project_id,
        identifier="obs.example.test",
        kind="domain",
        details={"exposure": "external", "criticality": "high"},
    )
    inventory_service.upsert_service(
        session,
        project_id=project_id,
        asset_id=asset.id,
        port=443,
        protocol="tcp",
        name="https",
        product="nginx",
        version="1.24",
    )
    csv_content = (
        b"title,description,severity,cwe,cvss_score,asset,port,protocol,evidence\n"
        b"Observability finding,Evidence ref for graph,medium,CWE-79,5.4,"
        b"obs.example.test,443,tcp,observed output line\n"
    )
    ingestion_service.ingest_report(
        session,
        data_dir=settings.app.data_dir,
        actor_id="tester",
        project_id=project_id,
        filename="obs-report.csv",
        content=csv_content,
    )
    session.commit()
    findings = findings_service.list_findings(session, project_id=project_id)
    evidence_ids = sorted(
        {eid for finding in findings for eid in (finding.evidence_ids or [])}
    )
    return project_id, evidence_ids, findings[0].id


def _app_with_provider(settings: Settings, provider: LLMProvider) -> Any:
    app = create_app(settings)
    app.dependency_overrides[get_llm_provider] = lambda: provider
    return app


def test_campaign_observability_services_api_graph_and_ui(
    client: TestClient, session: Session, settings: Settings
) -> None:
    project_id, evidence_ids, finding_id = _seed_observable_project(
        session, settings, "Phase 7 Observability"
    )
    result = run_capability_supervisor(
        session,
        settings=settings,
        project_id=project_id,
        actor_id="tester",
        objective="Build observable goal campaign",
        provider=ObservablePipelineProvider(),
    )
    assert result.status == "completed"
    campaign = campaigns_service.get_campaign(session, result.campaign_id)
    blackboard_service.publish_blackboard(
        session,
        campaign_id=campaign.id,
        namespace="shared",
        key="notes",
        value={"graph": True},
        session_id=result.id,
        actor_id="tester",
    )
    assert evidence_ids

    trace = campaign_trace(session, campaign.id)
    assert trace["counts"]["sessions"] == 3
    assert trace["counts"]["actions"] >= 8
    assert trace["counts"]["messages"] >= 4
    assert trace["counts"]["blackboard"] == 1
    assert trace["counts"]["entity_links"] > 0
    graph = provenance_graph(trace)
    node_types = {node["type"] for node in graph["nodes"]}
    assert {"campaign", "session", "action", "capability", "message"}.issubset(
        node_types
    )
    assert "evidence" in node_types
    assert any(
        node["type"] == "evidence" and node["id"] == f"evidence:{evidence_ids[0]}"
        for node in graph["nodes"]
    )
    relations = {edge["relation"] for edge in graph["edges"]}
    assert {"member_of", "delegated_to", "produced_by", "executed", "sent"}.issubset(
        relations
    )
    assert "references" in relations
    evidence_node = next(
        node for node in graph["nodes"] if node["type"] == "evidence"
    )
    assert evidence_node["url"] == f"/evidence/{evidence_ids[0]}"

    budgets = campaign_budget_trace(session, campaign.id)
    assert len(budgets["grants"]) == 4
    assert budgets["ledger"]
    assert budgets["grants"][0]["summary"]["turns"]["used"] > 0

    approvals = campaign_approvals(session, campaign.id)
    assert approvals == []
    audit_events = campaign_audit_events(session, campaign.id)
    assert any(event.action == "agent.session_finished" for event in audit_events)
    assert any(event.action == "agent.action" for event in audit_events)
    session_detail = agent_session_trace(session, result.id)
    assert session_detail["session"]["id"] == result.id
    assert session_detail["actions"]
    assert session_detail["budget"] is not None

    api_root = f"/api/projects/{project_id}/agent-campaigns/{campaign.id}"
    assert client.get(api_root).status_code == 200
    sessions_payload = client.get(f"{api_root}/sessions").json()
    assert {item["id"] for item in sessions_payload} >= {result.id}
    session_api = client.get(f"{api_root}/sessions/{result.id}")
    assert session_api.status_code == 200
    assert session_api.json()["session"]["id"] == result.id
    messages = client.get(f"{api_root}/messages").json()
    assert len(messages) == trace["counts"]["messages"]
    delegates = client.get(f"{api_root}/messages?kind=delegate").json()
    assert delegates and all(item["kind"] == "delegate" for item in delegates)
    blackboard = client.get(f"{api_root}/blackboard").json()
    assert blackboard[0]["key"] == "notes"
    budgets_api = client.get(f"{api_root}/budgets").json()
    assert len(budgets_api["grants"]) == len(budgets["grants"])
    assert budgets_api["ledger"]
    links_api = client.get(f"{api_root}/links").json()
    assert links_api
    graph_api = client.get(f"{api_root}/graph").json()
    assert graph_api["counts"]["nodes"] == graph["counts"]["nodes"]
    approvals_api = client.get(f"{api_root}/approvals").json()
    assert approvals_api == []
    audit_api = client.get(f"{api_root}/audit").json()
    assert any(item["action"] == "agent.action" for item in audit_api)
    filtered_audit = client.get(
        f"/api/projects/{project_id}/audit?campaign_id={campaign.id}"
    ).json()
    assert {item["action"] for item in filtered_audit} <= {
        item["action"] for item in audit_api
    }
    assert client.get(f"/api/audit?campaign_id={campaign.id}").status_code == 200

    listing_page = client.get("/campaigns")
    assert listing_page.status_code == 200
    assert "Build observable goal campaign" in listing_page.text
    assert f"/campaigns/{campaign.id}" in listing_page.text
    project_page = client.get(f"/projects/{project_id}")
    assert f"/campaigns/{campaign.id}" in project_page.text

    detail_page = client.get(f"/campaigns/{campaign.id}")
    assert detail_page.status_code == 200
    for marker in (
        "Build observable goal campaign",
        "Delegation tree and transcript",
        "Transcript / actions",
        "Budgets and usage ledger",
        "Messages",
        "Shared blackboard",
        "Provenance graph",
        "recon_agent",
        "analysis_agent",
        "recon_analysis",
        "analysis_findings",
        "delegated_to",
        "executed",
        f"/evidence/{evidence_ids[0]}",
        f"/findings/{finding_id}",
    ):
        assert marker in detail_page.text, marker
    assert "shared/notes" in detail_page.text

    campaign_two, supervisor_two = create_goal_campaign(
        session,
        project_id=project_id,
        actor_id="tester",
        objective="Active detail controls campaign",
    )
    active_detail = client.get(f"/campaigns/{campaign_two.id}")
    assert active_detail.status_code == 200
    assert "Pause campaign" in active_detail.text
    assert "Resume campaign" in active_detail.text
    assert "Cancel campaign" in active_detail.text
    assert "Pause session" in active_detail.text
    assert "Cancel session" in active_detail.text
    assert (
        acl.resolve_project_id_for_path(session, f"/campaigns/{campaign_two.id}")
        == project_id
    )
    assert (
        acl.resolve_project_id_for_path(
            session, f"/ui/agent-campaigns/{campaign_two.id}/pause"
        )
        == project_id
    )
    assert (
        acl.resolve_project_id_for_path(
            session, f"/ui/agent-sessions/{supervisor_two.id}/cancel"
        )
        == project_id
    )


def test_campaign_approval_actions_api_and_ui(
    client: TestClient, session: Session, settings: Settings
) -> None:
    project_id = _project(session, "Phase 7 Approvals", auth=True)
    campaign, supervisor = create_goal_campaign(
        session,
        project_id=project_id,
        actor_id="tester",
        objective="Approval observability",
    )
    child = campaigns_service.create_agent_session(
        session,
        campaign_id=campaign.id,
        actor_id="tester",
        agent_definition_id="recon_agent",
        goal="Request approval-gated scan",
        parent_session_id=supervisor.id,
    )
    paused = run_agent_session(
        session,
        settings=settings,
        session_id=child.id,
        actor_id="tester",
        provider=ScriptedProvider(
            [
                {
                    "action_type": "request_tool",
                    "capability_id": "recon_consequential",
                    "method": "vuln_scan",
                    "target": "127.0.0.1",
                    "port": 80,
                    "protocol": "tcp",
                    "parameters": {},
                }
            ]
        ),
    )
    assert paused.status == "waiting_approval"
    approvals = campaign_approvals(session, campaign.id)
    assert len(approvals) == 1
    approval = approvals[0]
    assert approval["status"] == "pending"
    assert approval["job_method"] == "vuln_scan"
    assert approval["job_target"] == "127.0.0.1"

    api_approvals = client.get(
        f"/api/projects/{project_id}/agent-campaigns/{campaign.id}/approvals"
    ).json()
    assert len(api_approvals) == 1
    assert api_approvals[0]["job_method"] == "vuln_scan"
    detail = client.get(f"/campaigns/{campaign.id}")
    assert detail.status_code == 200
    assert "Approvals" in detail.text
    assert "vuln_scan" in detail.text
    assert f"/ui/approvals/{approval['id']}/approve" in detail.text
    assert f"/ui/approvals/{approval['id']}/deny" in detail.text
    assert "request_tool" in detail.text
    assert "recon_consequential" in detail.text


def test_session_control_endpoints_with_provider(
    session: Session, settings: Settings
) -> None:
    provider = ScriptedProvider(
        [
            {
                "action_type": "finish",
                "outcome": "completed",
                "reason": "objective_satisfied",
                "summary": "Session resumed via API.",
            }
        ]
    )
    app = _app_with_provider(settings, provider)
    with TestClient(app) as test_client:
        created = test_client.post("/api/projects", json={"name": "Phase 7 Controls"})
        assert created.status_code == 201
        project_id = created.json()["id"]
        campaign_resp = test_client.post(
            f"/api/projects/{project_id}/agent-campaigns",
            json={"objective": "Session API controls", "start": False},
        )
        assert campaign_resp.status_code == 201
        trace = campaign_resp.json()
        campaign_id = trace["campaign"]["id"]
        supervisor_id = trace["sessions"][0]["id"]

        paused = test_client.post(
            f"/api/projects/{project_id}/agent-campaigns/{campaign_id}/sessions/"
            f"{supervisor_id}/pause"
        )
        assert paused.status_code == 200
        assert paused.json()["session"]["status"] == "waiting_human"
        assert paused.json()["session"]["pause_requested"] is True

        resumed = test_client.post(
            f"/api/projects/{project_id}/agent-campaigns/{campaign_id}/sessions/"
            f"{supervisor_id}/resume"
        )
        assert resumed.status_code == 200, resumed.text
        assert resumed.json()["session"]["status"] == "completed"
        assert resumed.json()["session"]["outcome"] == "completed"

        # A completed session cannot be cancelled/paused.
        again = test_client.post(
            f"/api/projects/{project_id}/agent-campaigns/{campaign_id}/sessions/"
            f"{supervisor_id}/cancel"
        )
        assert again.status_code == 409
