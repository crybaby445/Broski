"""Agent message bus: send, claim, complete, wait matching, and wake-up."""

from __future__ import annotations

import json
from typing import Any

from pydantic import ValidationError as PydanticValidationError
from sqlalchemy import and_, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from broski.agents.contracts import AgentMessage as AgentMessageContract
from broski.agents.contracts import (
    HandoffPayload,
    MessageKind,
    parse_handoff_payload,
)
from broski.core.errors import NotFoundError, ValidationError
from broski.db.models import AgentCampaign, AgentMessageRecord, AgentSession, utcnow
from broski.domain.audit import record_audit_event

MESSAGE_STATUSES = ("pending", "delivered", "processed", "failed", "cancelled")
COMPLETE_STATUSES = ("processed", "failed", "cancelled")
MAX_MESSAGE_PAYLOAD_BYTES = 262_144


def message_snapshot(message: AgentMessageRecord) -> dict[str, Any]:
    return {
        "id": message.id,
        "campaign_id": message.campaign_id,
        "project_id": message.project_id,
        "from_session_id": message.from_session_id,
        "to_session_id": message.to_session_id,
        "to_agent_id": message.to_agent_id,
        "topic": message.topic,
        "kind": message.kind,
        "payload": dict(message.payload or {}),
        "correlation_id": message.correlation_id,
        "parent_message_id": message.parent_message_id,
        "idempotency_key": message.idempotency_key,
        "status": message.status,
        "error": message.error,
        "created_at": message.created_at.isoformat() if message.created_at else None,
        "delivered_at": (
            message.delivered_at.isoformat() if message.delivered_at else None
        ),
        "processed_at": (
            message.processed_at.isoformat() if message.processed_at else None
        ),
    }


def _get_campaign(db: Session, campaign_id: str) -> AgentCampaign:
    campaign = db.get(AgentCampaign, campaign_id)
    if campaign is None:
        raise NotFoundError(
            f"Agent campaign '{campaign_id}' not found",
            code="agent_campaign_not_found",
        )
    return campaign


def _validate_session_in_campaign(
    db: Session, *, session_id: str, campaign_id: str, field_name: str
) -> AgentSession:
    agent_session = db.get(AgentSession, session_id)
    if agent_session is None:
        raise NotFoundError(
            f"Agent session '{session_id}' not found",
            code="agent_session_not_found",
        )
    if agent_session.campaign_id != campaign_id:
        raise ValidationError(
            f"{field_name} session must belong to the same campaign",
            code="invalid_agent_message",
        )
    return agent_session


def send_message(
    db: Session,
    *,
    campaign_id: str,
    from_session_id: str,
    actor_id: str,
    to_session_id: str | None = None,
    to_agent_id: str | None = None,
    topic: str | None = None,
    kind: str = "status",
    payload: dict[str, Any] | None = None,
    correlation_id: str | None = None,
    parent_message_id: str | None = None,
    idempotency_key: str | None = None,
    wake: bool = True,
    commit: bool = True,
) -> AgentMessageRecord:
    campaign = _get_campaign(db, campaign_id)
    _validate_session_in_campaign(
        db,
        session_id=from_session_id,
        campaign_id=campaign.id,
        field_name="from",
    )
    if to_session_id is not None:
        _validate_session_in_campaign(
            db,
            session_id=to_session_id,
            campaign_id=campaign.id,
            field_name="to",
        )
    if idempotency_key:
        existing = db.scalars(
            select(AgentMessageRecord)
            .where(
                AgentMessageRecord.campaign_id == campaign.id,
                AgentMessageRecord.idempotency_key == idempotency_key,
            )
            .limit(1)
        ).first()
        if existing is not None:
            return existing
    try:
        contract = AgentMessageContract(
            campaign_id=campaign.id,
            from_session_id=from_session_id,
            to_session_id=to_session_id,
            to_agent_id=to_agent_id,
            topic=topic,
            kind=MessageKind(kind),
            payload=dict(payload or {}),
            correlation_id=correlation_id,
            parent_message_id=parent_message_id,
        )
    except (ValueError, PydanticValidationError) as exc:
        raise ValidationError(
            f"Invalid agent message: {exc}", code="invalid_agent_message"
        ) from exc
    serialized_payload = json.dumps(
        dict(contract.payload), sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8")
    if len(serialized_payload) > MAX_MESSAGE_PAYLOAD_BYTES:
        raise ValidationError(
            f"Message payload exceeds {MAX_MESSAGE_PAYLOAD_BYTES} bytes",
            code="message_payload_too_large",
        )
    if contract.kind == MessageKind.HANDOFF:
        try:
            parse_handoff_payload(dict(contract.payload))
        except (ValueError, PydanticValidationError) as exc:
            raise ValidationError(
                f"Invalid handoff payload: {exc}", code="invalid_handoff_payload"
            ) from exc
    message = AgentMessageRecord(
        campaign_id=campaign.id,
        project_id=campaign.project_id,
        from_session_id=from_session_id,
        to_session_id=to_session_id,
        to_agent_id=to_agent_id,
        topic=topic,
        kind=contract.kind.value,
        payload=dict(contract.payload),
        correlation_id=correlation_id,
        parent_message_id=parent_message_id,
        idempotency_key=idempotency_key,
        status="pending",
    )
    if idempotency_key:
        try:
            with db.begin_nested():
                db.add(message)
                db.flush()
        except IntegrityError:
            existing = db.scalars(
                select(AgentMessageRecord)
                .where(
                    AgentMessageRecord.campaign_id == campaign.id,
                    AgentMessageRecord.idempotency_key == idempotency_key,
                )
                .limit(1)
            ).first()
            if existing is not None:
                if commit:
                    db.commit()
                return existing
            raise
    else:
        db.add(message)
        db.flush()
    record_audit_event(
        db,
        actor_id=actor_id,
        action="agent.message_sent",
        entity_type="agent_message",
        entity_id=message.id,
        project_id=campaign.project_id,
        details=message_snapshot(message),
    )
    db.flush()
    if wake:
        wake_waiting_sessions(
            db, message=message, actor_id=actor_id, commit=False
        )
    if commit:
        db.commit()
    return message


def send_handoff(
    db: Session,
    *,
    campaign_id: str,
    from_session_id: str,
    actor_id: str,
    payload: dict[str, Any] | HandoffPayload,
    to_session_id: str | None = None,
    to_agent_id: str | None = None,
    topic: str | None = None,
    correlation_id: str | None = None,
    parent_message_id: str | None = None,
    idempotency_key: str | None = None,
    wake: bool = True,
    commit: bool = True,
) -> AgentMessageRecord:
    raw_payload = (
        dict(payload)
        if isinstance(payload, dict)
        else payload.model_dump(mode="json")
    )
    try:
        validated = parse_handoff_payload(raw_payload)
    except (ValueError, PydanticValidationError) as exc:
        raise ValidationError(
            f"Invalid handoff payload: {exc}", code="invalid_handoff_payload"
        ) from exc
    return send_message(
        db,
        campaign_id=campaign_id,
        from_session_id=from_session_id,
        actor_id=actor_id,
        to_session_id=to_session_id,
        to_agent_id=to_agent_id,
        topic=topic,
        kind="handoff",
        payload=validated.model_dump(mode="json"),
        correlation_id=correlation_id,
        parent_message_id=parent_message_id,
        idempotency_key=idempotency_key,
        wake=wake,
        commit=commit,
    )


def get_message(db: Session, message_id: str) -> AgentMessageRecord:
    message = db.get(AgentMessageRecord, message_id)
    if message is None:
        raise NotFoundError(
            f"Agent message '{message_id}' not found", code="agent_message_not_found"
        )
    return message


def list_messages(
    db: Session,
    *,
    campaign_id: str | None = None,
    session_id: str | None = None,
    status: str | None = None,
    limit: int = 200,
) -> list[AgentMessageRecord]:
    stmt = select(AgentMessageRecord).order_by(
        AgentMessageRecord.created_at, AgentMessageRecord.id
    )
    if campaign_id is not None:
        stmt = stmt.where(AgentMessageRecord.campaign_id == campaign_id)
    if session_id is not None:
        stmt = stmt.where(
            or_(
                AgentMessageRecord.to_session_id == session_id,
                AgentMessageRecord.from_session_id == session_id,
            )
        )
    if status is not None:
        stmt = stmt.where(AgentMessageRecord.status == status)
    return list(db.scalars(stmt.limit(limit)))


def claim_pending_messages(
    db: Session,
    *,
    session_id: str | None = None,
    agent_definition_id: str | None = None,
    to_agent_id: str | None = None,
    topic: str | None = None,
    limit: int = 20,
    actor_id: str = "agent-runtime",
    commit: bool = True,
) -> list[AgentMessageRecord]:
    if session_id is None and to_agent_id is None and topic is None:
        raise ValidationError(
            "claim_pending_messages requires session_id, to_agent_id, or topic",
            code="invalid_message_claim",
        )
    recipient_clauses: list[Any] = []
    if session_id is not None:
        agent_session = db.get(AgentSession, session_id)
        if agent_session is None:
            raise NotFoundError(
                f"Agent session '{session_id}' not found",
                code="agent_session_not_found",
            )
        resolved_agent_id = agent_definition_id or agent_session.agent_definition_id
        recipient_clauses.append(AgentMessageRecord.to_session_id == session_id)
        recipient_clauses.append(
            and_(
                AgentMessageRecord.to_session_id.is_(None),
                AgentMessageRecord.to_agent_id == resolved_agent_id,
            )
        )
    elif to_agent_id is not None:
        recipient_clauses.append(
            and_(
                AgentMessageRecord.to_session_id.is_(None),
                AgentMessageRecord.to_agent_id == to_agent_id,
            )
        )
    if topic is not None:
        recipient_clauses.append(AgentMessageRecord.topic == topic)
    stmt = (
        select(AgentMessageRecord)
        .where(
            AgentMessageRecord.status == "pending",
            or_(*recipient_clauses),
        )
        .order_by(AgentMessageRecord.created_at, AgentMessageRecord.id)
        .limit(limit)
    )
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)
    messages = list(db.scalars(stmt))
    now = utcnow()
    for message in messages:
        message.status = "delivered"
        message.delivered_at = message.delivered_at or now
        message.updated_at = now
        record_audit_event(
            db,
            actor_id=actor_id,
            action="agent.message_delivered",
            entity_type="agent_message",
            entity_id=message.id,
            project_id=message.project_id,
            details=message_snapshot(message),
        )
    if messages:
        db.flush()
    if commit:
        db.commit()
    return messages


def _wait_conditions(
    *,
    session_id: str,
    agent_definition_id: str,
    target_session_id: str | None,
    correlation_id: str | None,
) -> list[Any]:
    clauses: list[Any] = [
        AgentMessageRecord.to_session_id == session_id,
        and_(
            AgentMessageRecord.to_session_id.is_(None),
            AgentMessageRecord.to_agent_id == agent_definition_id,
        ),
    ]
    criteria: list[Any] = []
    if target_session_id is not None:
        criteria.append(AgentMessageRecord.from_session_id == target_session_id)
    if correlation_id is not None:
        criteria.append(AgentMessageRecord.correlation_id == correlation_id)
    if not criteria:
        raise ValidationError(
            "Wait matching requires target_session_id or correlation_id",
            code="invalid_wait_criteria",
        )
    return [or_(*clauses), *criteria]


def has_matching_wait_message(
    db: Session,
    *,
    session_id: str,
    agent_definition_id: str,
    target_session_id: str | None = None,
    correlation_id: str | None = None,
) -> bool:
    conditions = _wait_conditions(
        session_id=session_id,
        agent_definition_id=agent_definition_id,
        target_session_id=target_session_id,
        correlation_id=correlation_id,
    )
    message_id = db.scalars(
        select(AgentMessageRecord.id)
        .where(
            AgentMessageRecord.status.in_(("pending", "delivered")),
            *conditions,
        )
        .order_by(AgentMessageRecord.created_at, AgentMessageRecord.id)
        .limit(1)
    ).first()
    return message_id is not None


def claim_wait_message(
    db: Session,
    *,
    session_id: str,
    agent_definition_id: str,
    actor_id: str,
    target_session_id: str | None = None,
    correlation_id: str | None = None,
    commit: bool = True,
) -> AgentMessageRecord | None:
    conditions = _wait_conditions(
        session_id=session_id,
        agent_definition_id=agent_definition_id,
        target_session_id=target_session_id,
        correlation_id=correlation_id,
    )
    stmt = (
        select(AgentMessageRecord)
        .where(
            AgentMessageRecord.status.in_(("pending", "delivered")),
            *conditions,
        )
        .order_by(AgentMessageRecord.created_at, AgentMessageRecord.id)
        .limit(1)
    )
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)
    message = db.scalars(stmt).first()
    if message is None:
        if commit:
            db.commit()
        return None
    now = utcnow()
    message.status = "processed"
    message.delivered_at = message.delivered_at or now
    message.processed_at = now
    message.updated_at = now
    record_audit_event(
        db,
        actor_id=actor_id,
        action="agent.message_processed",
        entity_type="agent_message",
        entity_id=message.id,
        project_id=message.project_id,
        details=message_snapshot(message),
    )
    db.flush()
    if commit:
        db.commit()
    return message


def complete_messages(
    db: Session,
    *,
    message_ids: list[str],
    actor_id: str,
    status: str = "processed",
    error: str | None = None,
    commit: bool = True,
) -> int:
    if status not in COMPLETE_STATUSES:
        raise ValidationError(
            f"message status must be one of {COMPLETE_STATUSES}",
            code="invalid_message_status",
        )
    if not message_ids:
        return 0
    stmt = select(AgentMessageRecord).where(
        AgentMessageRecord.id.in_(message_ids),
        AgentMessageRecord.status.in_(("pending", "delivered")),
    )
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)
    messages = list(db.scalars(stmt))
    now = utcnow()
    updated = 0
    for message in messages:
        message.status = status
        message.error = error if status == "failed" else message.error
        message.processed_at = now
        message.updated_at = now
        updated += 1
        record_audit_event(
            db,
            actor_id=actor_id,
            action="agent.message_processed",
            entity_type="agent_message",
            entity_id=message.id,
            project_id=message.project_id,
            details={**message_snapshot(message), "completion_error": error},
        )
    if updated:
        db.flush()
    if commit:
        db.commit()
    return updated


def complete_message(
    db: Session,
    *,
    message_id: str,
    actor_id: str,
    status: str = "processed",
    error: str | None = None,
    commit: bool = True,
) -> AgentMessageRecord:
    message = get_message(db, message_id)
    if message.status not in ("pending", "delivered"):
        raise ValidationError(
            f"Message is not completable (status: {message.status})",
            code="message_not_completable",
        )
    complete_messages(
        db,
        message_ids=[message.id],
        actor_id=actor_id,
        status=status,
        error=error,
        commit=commit,
    )
    return message


def wake_waiting_sessions(
    db: Session,
    *,
    message: AgentMessageRecord,
    actor_id: str,
    commit: bool = False,
) -> list[str]:
    sessions = list(
        db.scalars(
            select(AgentSession).where(
                AgentSession.campaign_id == message.campaign_id,
                AgentSession.status.in_(("waiting_child", "waiting_message")),
            )
        )
    )
    woken: list[str] = []
    now = utcnow()
    for agent_session in sessions:
        last_decision = dict(agent_session.last_decision or {})
        wait_target = last_decision.get("wait_target_session_id")
        wait_correlation = last_decision.get("wait_correlation_id")
        addressed = message.to_session_id == agent_session.id or (
            message.to_session_id is None
            and message.to_agent_id == agent_session.agent_definition_id
        )
        if not addressed:
            continue
        if (
            isinstance(wait_target, str)
            and wait_target
            and message.from_session_id != wait_target
        ):
            continue
        if (
            isinstance(wait_correlation, str)
            and wait_correlation
            and message.correlation_id != wait_correlation
        ):
            continue
        agent_session.status = "created"
        agent_session.suspension_reason = None
        agent_session.lease_owner = None
        agent_session.lease_expires_at = None
        agent_session.heartbeat_at = None
        agent_session.updated_at = now
        last_decision["woken_by_message_id"] = message.id
        last_decision["woken_at"] = now.isoformat()
        agent_session.last_decision = last_decision
        record_audit_event(
            db,
            actor_id=actor_id,
            action="agent.session_woken",
            entity_type="agent_session",
            entity_id=agent_session.id,
            project_id=agent_session.project_id,
            details={
                "session_id": agent_session.id,
                "message_id": message.id,
                "correlation_id": message.correlation_id,
            },
        )
        woken.append(agent_session.id)
    if woken:
        db.flush()
    if commit:
        db.commit()
    return woken
