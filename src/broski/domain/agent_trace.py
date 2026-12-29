"""Read-only campaign/session observability, budget trace, and provenance graph."""

from __future__ import annotations

from collections import Counter
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.db.models import (
    AgentBudgetGrant,
    AgentBudgetReservation,
    AgentUsageEvent,
    ApprovalRequest,
    AuditEvent,
    EntityLinkRecord,
)
from broski.domain import agent_blackboard as blackboard_service
from broski.domain import agent_budgets as budgets_service
from broski.domain import agent_campaigns as campaigns_service
from broski.domain import agent_messages as messages_service
from broski.domain import jobs as job_service
from broski.domain.audit import list_audit_events
from broski.domain.entity_links import entity_link_snapshot, list_entity_links

_HANDOFF_CAPABILITY: dict[str, str] = {
    "recon_summary": "recon_analysis",
    "research_items": "research_intelligence",
    "validation_verdicts": "validation_evidence",
    "analysis_summary": "analysis_findings",
    "exploitation_candidates": "exploitation_sweep",
    "report_input": "reporting_draft",
    "evidence_summary": "evidence_review",
}
_REF_KEYS: dict[str, str] = {
    "asset_ids": "asset",
    "service_ids": "service",
    "finding_ids": "finding",
    "evidence_ids": "evidence",
    "endpoint_ids": "recon_endpoint",
    "item_ids": "research_item",
    "record_ids": "validation_record",
    "request_ids": "exploitation_request",
    "confirmed_ids": "validation_record",
    "refuted_ids": "validation_record",
    "inconclusive_ids": "validation_record",
    "needs_review_ids": "validation_record",
    "flagged_finding_ids": "finding",
}
_SINGLE_REF_KEYS: dict[str, str] = {
    "job_id": "job",
    "report_id": "report",
    "child_session_id": "session",
    "message_id": "message",
}


def campaign_budget_trace(db: Session, campaign_id: str) -> dict[str, Any]:
    campaign = campaigns_service.get_campaign(db, campaign_id)
    grants = list(
        db.scalars(
            select(AgentBudgetGrant)
            .where(AgentBudgetGrant.campaign_id == campaign.id)
            .order_by(AgentBudgetGrant.created_at, AgentBudgetGrant.id)
        )
    )
    grant_payloads: list[dict[str, Any]] = []
    for grant in grants:
        grant_payloads.append(
            {
                "id": grant.id,
                "campaign_id": grant.campaign_id,
                "session_id": grant.session_id,
                "parent_grant_id": grant.parent_grant_id,
                "limits": budgets_service.grant_limits(grant).model_dump(mode="json"),
                "summary": budgets_service.grant_usage_summary(db, grant=grant),
                "created_at": grant.created_at.isoformat() if grant.created_at else None,
            }
        )
    reservations = list(
        db.scalars(
            select(AgentBudgetReservation)
            .where(AgentBudgetReservation.campaign_id == campaign.id)
            .order_by(
                AgentBudgetReservation.created_at.desc(),
                AgentBudgetReservation.id.desc(),
            )
            .limit(200)
        )
    )
    ledger = list(
        db.scalars(
            select(AgentUsageEvent)
            .where(AgentUsageEvent.campaign_id == campaign.id)
            .order_by(AgentUsageEvent.created_at.desc(), AgentUsageEvent.id.desc())
            .limit(300)
        )
    )
    return {
        "campaign_id": campaign.id,
        "grants": grant_payloads,
        "reservations": [
            {
                "id": item.id,
                "grant_id": item.grant_id,
                "campaign_id": item.campaign_id,
                "session_id": item.session_id,
                "dimension": item.dimension,
                "amount": item.amount,
                "status": item.status,
                "reason": item.reason,
                "created_at": (
                    item.created_at.isoformat() if item.created_at else None
                ),
            }
            for item in reservations
        ],
        "ledger": [
            {
                "id": event.id,
                "campaign_id": event.campaign_id,
                "session_id": event.session_id,
                "grant_id": event.grant_id,
                "reservation_id": event.reservation_id,
                "dimension": event.dimension,
                "amount": event.amount,
                "reason": event.reason,
                "created_at": (
                    event.created_at.isoformat() if event.created_at else None
                ),
            }
            for event in ledger
        ],
    }


def campaign_approvals(db: Session, campaign_id: str) -> list[dict[str, Any]]:
    campaign = campaigns_service.get_campaign(db, campaign_id)
    job_ids: set[str] = set()
    for agent_session in campaigns_service.list_sessions(db, campaign_id=campaign.id):
        for action in campaigns_service.list_actions(session_id=agent_session.id, db=db):
            if action.tool_job_id:
                job_ids.add(action.tool_job_id)
            if isinstance(action.result, dict):
                job_id = action.result.get("job_id")
                if isinstance(job_id, str):
                    job_ids.add(job_id)
    if not job_ids:
        return []
    approvals = list(
        db.scalars(
            select(ApprovalRequest)
            .where(ApprovalRequest.job_id.in_(sorted(job_ids)))
            .order_by(ApprovalRequest.created_at.desc(), ApprovalRequest.id.desc())
        )
    )
    payloads: list[dict[str, Any]] = []
    for approval in approvals:
        snapshot = job_service.approval_snapshot(approval)
        try:
            job = job_service.get_job(db, approval.job_id)
            snapshot["job_method"] = job.method
            snapshot["job_target"] = job.target
            snapshot["job_port"] = job.port
            snapshot["job_status"] = job.status
        except Exception:
            snapshot["job_method"] = None
            snapshot["job_target"] = None
            snapshot["job_port"] = None
            snapshot["job_status"] = None
        payloads.append(snapshot)
    return payloads


def _campaign_related_ids(db: Session, campaign_id: str) -> set[str]:
    campaign = campaigns_service.get_campaign(db, campaign_id)
    ids: set[str] = {campaign.id}
    sessions = campaigns_service.list_sessions(db, campaign_id=campaign.id)
    ids.update(session.id for session in sessions)
    for session in sessions:
        actions = campaigns_service.list_actions(db, session_id=session.id)
        ids.update(action.id for action in actions)
        for action in actions:
            if action.tool_job_id:
                ids.add(action.tool_job_id)
            if isinstance(action.result, dict):
                job_id = action.result.get("job_id")
                if isinstance(job_id, str):
                    ids.add(job_id)
    ids.update(
        message.id
        for message in messages_service.list_messages(db, campaign_id=campaign.id)
    )
    ids.update(
        entry.id
        for entry in blackboard_service.list_blackboard_entries(
            db, campaign_id=campaign.id
        )
    )
    approvals = campaign_approvals(db, campaign.id)
    ids.update(approval["id"] for approval in approvals)
    for approval in approvals:
        job_id = approval.get("job_id")
        if isinstance(job_id, str):
            ids.add(job_id)
    return ids


def _contains_known_id(value: Any, known_ids: set[str]) -> bool:
    if isinstance(value, str):
        return value in known_ids
    if isinstance(value, dict):
        return any(_contains_known_id(item, known_ids) for item in value.values())
    if isinstance(value, list):
        return any(_contains_known_id(item, known_ids) for item in value)
    return False


def campaign_audit_events(
    db: Session, campaign_id: str, *, limit: int = 200
) -> list[AuditEvent]:
    campaign = campaigns_service.get_campaign(db, campaign_id)
    known_ids = _campaign_related_ids(db, campaign.id)
    events = list_audit_events(
        db, project_id=campaign.project_id, limit=min(2000, max(limit * 10, 500))
    )
    matched: list[AuditEvent] = []
    for event in events:
        if event.entity_id in known_ids or _contains_known_id(event.details, known_ids):
            matched.append(event)
        if len(matched) >= limit:
            break
    return matched


def campaign_trace(db: Session, campaign_id: str) -> dict[str, Any]:
    campaign = campaigns_service.get_campaign(db, campaign_id)
    sessions = campaigns_service.list_sessions(db, campaign_id=campaign.id)
    session_ids = {session.id for session in sessions}
    actions_by_session: dict[str, list[dict[str, Any]]] = {}
    action_ids: set[str] = set()
    for agent_session in sessions:
        actions = campaigns_service.list_actions(db, session_id=agent_session.id)
        action_ids.update(action.id for action in actions)
        actions_by_session[agent_session.id] = [
            campaigns_service.action_snapshot(action) for action in actions
        ]
    messages = [
        messages_service.message_snapshot(message)
        for message in messages_service.list_messages(
            db, campaign_id=campaign.id, limit=500
        )
    ]
    message_ids = {message["id"] for message in messages}
    blackboard = [
        blackboard_service.blackboard_snapshot(entry)
        for entry in blackboard_service.list_blackboard_entries(
            db, campaign_id=campaign.id
        )
    ]
    known_ids = session_ids | action_ids | message_ids
    all_links: list[EntityLinkRecord] = list_entity_links(
        db, project_id=campaign.project_id, limit=1000
    )
    links = [
        entity_link_snapshot(link)
        for link in all_links
        if link.source_session_id in session_ids
        or (
            link.from_type in ("session", "action", "message")
            and link.from_id in known_ids
        )
        or (
            link.to_type in ("session", "action", "message")
            and link.to_id in known_ids
        )
    ]
    session_payloads = []
    for agent_session in sessions:
        payload = campaigns_service.session_snapshot(agent_session)
        payload["actions"] = actions_by_session.get(agent_session.id, [])
        session_payloads.append(payload)
    return {
        "campaign": campaigns_service.campaign_snapshot(campaign),
        "sessions": session_payloads,
        "messages": messages,
        "blackboard": blackboard,
        "approvals": campaign_approvals(db, campaign.id),
        "entity_links": links,
        "counts": {
            "sessions": len(sessions),
            "actions": len(action_ids),
            "messages": len(messages),
            "blackboard": len(blackboard),
            "entity_links": len(links),
        },
    }


def _entity_url(
    entity_type: str,
    entity_id: str,
    *,
    project_id: str,
    campaign_id: str,
) -> str | None:
    if entity_type == "campaign":
        return f"/campaigns/{entity_id}"
    if entity_type == "session":
        return f"/campaigns/{campaign_id}#session-{entity_id}"
    if entity_type == "action":
        return f"/campaigns/{campaign_id}#action-{entity_id}"
    if entity_type == "message":
        return f"/campaigns/{campaign_id}#message-{entity_id}"
    if entity_type == "evidence":
        return f"/evidence/{entity_id}"
    if entity_type == "finding":
        return f"/findings/{entity_id}"
    if entity_type == "research_item":
        return f"/research/{entity_id}"
    if entity_type == "validation_record":
        return f"/validation/{entity_id}"
    if entity_type == "report":
        return f"/reports/{entity_id}"
    if entity_type == "job":
        return f"/jobs/{entity_id}"
    if entity_type == "exploitation_request":
        return f"/exploitation/{entity_id}"
    if entity_type in ("asset", "service", "recon_endpoint", "recon_lead"):
        return f"/projects/{project_id}#assets"
    return None


def _collect_result_refs(value: Any, refs: set[tuple[str, str]]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and key in _REF_KEYS and isinstance(item, list):
                entity_type = _REF_KEYS[key]
                for entry in item:
                    if isinstance(entry, str):
                        refs.add((entity_type, entry))
            elif isinstance(key, str) and key in _SINGLE_REF_KEYS:
                entity_type = _SINGLE_REF_KEYS[key]
                if isinstance(item, str):
                    refs.add((entity_type, item))
            elif key == "evidence" and isinstance(item, list):
                for entry in item:
                    if isinstance(entry, dict) and isinstance(entry.get("id"), str):
                        refs.add(("evidence", entry["id"]))
            elif isinstance(item, dict | list):
                _collect_result_refs(item, refs)


def provenance_graph(trace: dict[str, Any]) -> dict[str, Any]:
    campaign = trace["campaign"]
    campaign_id = campaign["id"]
    project_id = campaign["project_id"]
    nodes: dict[str, dict[str, Any]] = {}
    edge_keys: set[tuple[str, str, str]] = set()

    def add_node(
        node_id: str,
        node_type: str,
        label: str,
        *,
        status: str | None = None,
        url: str | None = None,
    ) -> str:
        if node_id not in nodes:
            nodes[node_id] = {
                "id": node_id,
                "type": node_type,
                "label": label,
                "status": status,
                "url": url
                or _entity_url(
                    node_type,
                    node_id.split(":", 1)[1],
                    project_id=project_id,
                    campaign_id=campaign_id,
                ),
            }
        return node_id

    def add_edge(from_id: str, to_id: str, relation: str) -> None:
        if from_id != to_id:
            edge_keys.add((from_id, to_id, relation))

    def ensure_entity(
        entity_type: str, entity_id: str, label: str | None = None
    ) -> str:
        node_id = f"{entity_type}:{entity_id}"
        return add_node(
            node_id,
            entity_type,
            label or f"{entity_type} · {entity_id[:8]}",
        )

    add_node(
        f"campaign:{campaign_id}",
        "campaign",
        campaign.get("objective", "Campaign"),
        status=campaign.get("status"),
        url=f"/campaigns/{campaign_id}",
    )
    for session in trace["sessions"]:
        session_id = session["id"]
        add_node(
            f"session:{session_id}",
            "session",
            f"{session['agent_definition_id']} · {session['status']}",
            status=session["status"],
        )
        add_edge(
            f"session:{session_id}",
            f"campaign:{campaign_id}",
            "member_of",
        )
        parent_session_id = session.get("parent_session_id")
        if isinstance(parent_session_id, str) and parent_session_id:
            add_edge(
                f"session:{parent_session_id}",
                f"session:{session_id}",
                "delegated_to",
            )
        for action in session.get("actions", []):
            action_id = action["id"]
            add_node(
                f"action:{action_id}",
                "action",
                f"{action['action_type']} · {action['status']}",
                status=action["status"],
            )
            add_edge(f"action:{action_id}", f"session:{session_id}", "produced_by")
            request = action.get("request") or {}
            result = action.get("result") or {}
            capability_id = request.get("capability_id") or result.get("capability_id")
            if not isinstance(capability_id, str):
                handoff_kind = result.get("handoff_kind") or request.get("handoff_kind")
                if isinstance(handoff_kind, str):
                    capability_id = _HANDOFF_CAPABILITY.get(handoff_kind)
            if isinstance(capability_id, str) and capability_id:
                add_node(
                    f"capability:{capability_id}",
                    "capability",
                    capability_id,
                )
                relation = (
                    "requested"
                    if action["action_type"] == "request_tool"
                    else "executed"
                )
                add_edge(f"session:{session_id}", f"capability:{capability_id}", relation)
                add_edge(
                    f"action:{action_id}", f"capability:{capability_id}", "performs"
                )
            action_refs: set[tuple[str, str]] = set()
            _collect_result_refs(result, action_refs)
            for entity_type, entity_id in sorted(action_refs):
                entity_node = ensure_entity(entity_type, entity_id)
                add_edge(f"action:{action_id}", entity_node, "references")
    for message in trace["messages"]:
        message_id = message["id"]
        add_node(
            f"message:{message_id}",
            "message",
            f"{message['kind']} · {message['status']}",
            status=message["status"],
        )
        from_session_id = message.get("from_session_id")
        if isinstance(from_session_id, str) and from_session_id:
            add_edge(
                f"session:{from_session_id}",
                f"message:{message_id}",
                "sent",
            )
        to_session_id = message.get("to_session_id")
        if isinstance(to_session_id, str) and to_session_id:
            add_edge(
                f"message:{message_id}",
                f"session:{to_session_id}",
                "delivered_to",
            )
        message_refs: set[tuple[str, str]] = set()
        _collect_result_refs(message.get("payload") or {}, message_refs)
        for entity_type, entity_id in sorted(message_refs):
            entity_node = ensure_entity(entity_type, entity_id)
            add_edge(f"message:{message_id}", entity_node, "references")
    for link in trace["entity_links"]:
        from_node = ensure_entity(link["from_type"], link["from_id"])
        to_node = ensure_entity(link["to_type"], link["to_id"])
        add_edge(from_node, to_node, link["relation"])
    for node in nodes.values():
        if node["status"] is None:
            node["status"] = ""
    sorted_nodes = sorted(
        nodes.values(), key=lambda node: (node["type"], node["id"])
    )
    sorted_edges = [
        {"from": from_id, "to": to_id, "relation": relation}
        for from_id, to_id, relation in sorted(edge_keys)
    ]
    by_type = Counter(node["type"] for node in sorted_nodes)
    return {
        "nodes": sorted_nodes,
        "edges": sorted_edges,
        "counts": {
            "nodes": len(sorted_nodes),
            "edges": len(sorted_edges),
            "by_type": dict(sorted(by_type.items())),
        },
    }


def agent_session_trace(db: Session, session_id: str) -> dict[str, Any]:
    agent_session = campaigns_service.get_session(db, session_id)
    trace = campaign_trace(db, agent_session.campaign_id)
    session_payload = next(
        (item for item in trace["sessions"] if item["id"] == session_id),
        campaigns_service.session_snapshot(agent_session),
    )
    action_ids = {action["id"] for action in session_payload.get("actions", [])}
    messages = [
        message
        for message in trace["messages"]
        if message.get("from_session_id") == session_id
        or message.get("to_session_id") == session_id
    ]
    links = [
        link
        for link in trace["entity_links"]
        if link.get("source_session_id") == session_id
        or (link.get("from_type") == "session" and link.get("from_id") == session_id)
        or (link.get("to_type") == "session" and link.get("to_id") == session_id)
        or (link.get("from_type") == "action" and link.get("from_id") in action_ids)
    ]
    budget_trace = campaign_budget_trace(db, agent_session.campaign_id)
    grant = next(
        (item for item in budget_trace["grants"] if item["session_id"] == session_id),
        None,
    )
    return {
        "session": session_payload,
        "campaign": trace["campaign"],
        "budget": grant,
        "messages": messages,
        "entity_links": links,
        "actions": session_payload.get("actions", []),
    }
