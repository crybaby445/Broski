"""Hierarchical agent budgets: reservations, usage ledger, and rollups."""

from __future__ import annotations

from collections import deque

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from broski.agents.contracts import AgentBudgetLimits
from broski.core.config import Settings
from broski.core.errors import BroskiError, NotFoundError, ValidationError
from broski.db.models import (
    AgentBudgetGrant,
    AgentBudgetReservation,
    AgentUsageEvent,
    new_id,
    utcnow,
)

BUDGET_DIMENSIONS: tuple[str, ...] = (
    "turns",
    "tool_calls",
    "tokens",
    "cost_micros",
    "runtime_seconds",
    "child_agents",
)
LIMIT_FIELD_BY_DIMENSION: dict[str, str] = {
    "turns": "max_turns",
    "tool_calls": "max_tool_calls",
    "tokens": "max_tokens",
    "cost_micros": "max_cost_micros",
    "runtime_seconds": "max_runtime_seconds",
    "child_agents": "max_child_agents",
}
ALL_LIMIT_FIELDS: tuple[str, ...] = (
    "max_turns",
    "max_tool_calls",
    "max_tokens",
    "max_cost_micros",
    "max_runtime_seconds",
    "max_child_agents",
    "max_delegation_depth",
    "max_concurrent_tasks",
)


class BudgetExceededError(BroskiError):
    def __init__(
        self,
        *,
        dimension: str,
        requested: int,
        remaining: int,
        grant_id: str | None = None,
    ) -> None:
        super().__init__(
            f"Agent budget exceeded for {dimension}: requested {requested}, "
            f"remaining {remaining}",
            code="agent_budget_exceeded",
            status_code=409,
            details={
                "dimension": dimension,
                "requested": requested,
                "remaining": remaining,
                "grant_id": grant_id,
            },
        )
        self.dimension = dimension
        self.requested = requested
        self.remaining = remaining
        self.grant_id = grant_id


def default_agent_limits(settings: Settings) -> AgentBudgetLimits:
    return AgentBudgetLimits(
        max_turns=settings.llm.max_calls_per_analysis,
        max_tool_calls=settings.llm.max_calls_per_analysis,
        max_tokens=settings.llm.max_total_tokens_per_analysis,
        max_cost_micros=None,
        max_runtime_seconds=settings.plans.max_runtime_minutes * 60,
        max_child_agents=0,
        max_delegation_depth=0,
        max_concurrent_tasks=1,
    )


def _validate_dimension(dimension: str) -> None:
    if dimension not in LIMIT_FIELD_BY_DIMENSION:
        raise ValidationError(
            f"Unknown budget dimension '{dimension}'",
            code="invalid_budget_dimension",
        )


def _validate_amount(amount: int) -> int:
    if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
        raise ValidationError(
            "Budget amount must be a non-negative integer",
            code="invalid_budget_amount",
        )
    return amount


def _limit_columns(limits: AgentBudgetLimits) -> dict[str, int | None]:
    return {field: getattr(limits, field) for field in ALL_LIMIT_FIELDS}


def create_grant(
    db: Session,
    *,
    campaign_id: str,
    limits: AgentBudgetLimits,
    session_id: str | None = None,
    parent_grant_id: str | None = None,
    commit: bool = True,
) -> AgentBudgetGrant:
    grant = AgentBudgetGrant(
        campaign_id=campaign_id,
        session_id=session_id,
        parent_grant_id=parent_grant_id,
        **_limit_columns(limits),
    )
    db.add(grant)
    db.flush()
    if commit:
        db.commit()
    return grant


def grant_limits(grant: AgentBudgetGrant) -> AgentBudgetLimits:
    return AgentBudgetLimits(**{field: getattr(grant, field) for field in ALL_LIMIT_FIELDS})


def get_campaign_grant(db: Session, campaign_id: str) -> AgentBudgetGrant:
    grant = db.scalars(
        select(AgentBudgetGrant)
        .where(
            AgentBudgetGrant.campaign_id == campaign_id,
            AgentBudgetGrant.session_id.is_(None),
        )
        .order_by(AgentBudgetGrant.created_at, AgentBudgetGrant.id)
        .limit(1)
    ).first()
    if grant is None:
        raise NotFoundError(
            f"Campaign budget grant not found for campaign '{campaign_id}'",
            code="agent_budget_grant_not_found",
        )
    return grant


def get_session_grant(db: Session, session_id: str) -> AgentBudgetGrant:
    grant = db.scalars(
        select(AgentBudgetGrant)
        .where(AgentBudgetGrant.session_id == session_id)
        .order_by(AgentBudgetGrant.created_at, AgentBudgetGrant.id)
        .limit(1)
    ).first()
    if grant is None:
        raise NotFoundError(
            f"Session budget grant not found for session '{session_id}'",
            code="agent_budget_grant_not_found",
        )
    return grant


def _descendant_grant_ids(db: Session, grant: AgentBudgetGrant) -> list[str]:
    grants = list(
        db.scalars(
            select(AgentBudgetGrant).where(
                AgentBudgetGrant.campaign_id == grant.campaign_id
            )
        )
    )
    if grant.session_id is None:
        return sorted(item.id for item in grants)
    children: dict[str, list[str]] = {}
    for item in grants:
        if item.parent_grant_id is not None:
            children.setdefault(item.parent_grant_id, []).append(item.id)
    ids: list[str] = []
    queue: deque[str] = deque([grant.id])
    seen: set[str] = set()
    while queue:
        current = queue.popleft()
        if current in seen:
            continue
        seen.add(current)
        ids.append(current)
        queue.extend(children.get(current, []))
    return sorted(ids)


def _ancestor_ids(db: Session, grant: AgentBudgetGrant) -> list[str]:
    ids: list[str] = []
    current: AgentBudgetGrant | None = grant
    seen: set[str] = set()
    while current is not None and current.id not in seen:
        seen.add(current.id)
        ids.append(current.id)
        if current.parent_grant_id is None:
            break
        current = db.get(AgentBudgetGrant, current.parent_grant_id)
    if grant.session_id is not None:
        campaign_grant = db.scalars(
            select(AgentBudgetGrant)
            .where(
                AgentBudgetGrant.campaign_id == grant.campaign_id,
                AgentBudgetGrant.session_id.is_(None),
            )
            .limit(1)
        ).first()
        if campaign_grant is not None and campaign_grant.id not in seen:
            ids.append(campaign_grant.id)
    return sorted(ids)


def _lock_chain(db: Session, grant: AgentBudgetGrant) -> list[AgentBudgetGrant]:
    ids = _ancestor_ids(db, grant)
    stmt = (
        select(AgentBudgetGrant)
        .where(AgentBudgetGrant.id.in_(ids))
        .order_by(AgentBudgetGrant.id)
    )
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    locked = list(db.scalars(stmt))
    by_id = {item.id: item for item in locked}
    if grant.id not in by_id:
        locked.append(grant)
    return locked


def _usage_and_reserved(
    db: Session, *, grant: AgentBudgetGrant, dimension: str
) -> tuple[int, int]:
    grant_ids = _descendant_grant_ids(db, grant)
    used = db.scalar(
        select(func.coalesce(func.sum(AgentUsageEvent.amount), 0)).where(
            AgentUsageEvent.grant_id.in_(grant_ids),
            AgentUsageEvent.dimension == dimension,
        )
    )
    reserved = db.scalar(
        select(func.coalesce(func.sum(AgentBudgetReservation.amount), 0)).where(
            AgentBudgetReservation.grant_id.in_(grant_ids),
            AgentBudgetReservation.dimension == dimension,
            AgentBudgetReservation.status == "active",
        )
    )
    return int(used or 0), int(reserved or 0)


def remaining_for_grant(
    db: Session, *, grant: AgentBudgetGrant, dimension: str
) -> int | None:
    _validate_dimension(dimension)
    limit = getattr(grant, LIMIT_FIELD_BY_DIMENSION[dimension])
    if limit is None:
        return None
    used, reserved = _usage_and_reserved(db, grant=grant, dimension=dimension)
    return int(limit) - used - reserved


def available_budget(
    db: Session, *, grant: AgentBudgetGrant, dimension: str
) -> int | None:
    _validate_dimension(dimension)
    remaining_values: list[int] = []
    for item in _lock_chain(db, grant):
        remaining = remaining_for_grant(db, grant=item, dimension=dimension)
        if remaining is not None:
            remaining_values.append(remaining)
    if not remaining_values:
        return None
    return min(remaining_values)


def reserve_budget(
    db: Session,
    *,
    grant_id: str,
    dimension: str,
    amount: int,
    reason: str | None = None,
    commit: bool = True,
) -> AgentBudgetReservation:
    _validate_dimension(dimension)
    _validate_amount(amount)
    grant = db.get(AgentBudgetGrant, grant_id)
    if grant is None:
        raise NotFoundError(
            f"Budget grant '{grant_id}' not found",
            code="agent_budget_grant_not_found",
        )
    locked = _lock_chain(db, grant)
    locked_by_id = {item.id: item for item in locked}
    locked_grant = locked_by_id[grant.id]
    insufficient: list[tuple[int, str]] = []
    for item in locked:
        remaining = remaining_for_grant(db, grant=item, dimension=dimension)
        if remaining is None:
            continue
        if amount > remaining:
            insufficient.append((remaining, item.id))
    if insufficient:
        worst_remaining, worst_grant_id = min(insufficient)
        raise BudgetExceededError(
            dimension=dimension,
            requested=amount,
            remaining=max(worst_remaining, 0),
            grant_id=worst_grant_id,
        )
    reservation = AgentBudgetReservation(
        id=new_id(),
        grant_id=locked_grant.id,
        campaign_id=locked_grant.campaign_id,
        session_id=locked_grant.session_id,
        dimension=dimension,
        amount=amount,
        status="active",
        reason=reason,
    )
    db.add(reservation)
    db.flush()
    if commit:
        db.commit()
    return reservation


def consume_reservation(
    db: Session,
    *,
    reservation_id: str,
    actual_amount: int,
    reason: str | None = None,
    commit: bool = True,
) -> AgentBudgetReservation:
    _validate_amount(actual_amount)
    stmt = select(AgentBudgetReservation).where(
        AgentBudgetReservation.id == reservation_id
    )
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update()
    reservation = db.scalars(stmt).first()
    if reservation is None:
        raise NotFoundError(
            f"Budget reservation '{reservation_id}' not found",
            code="budget_reservation_not_found",
        )
    if reservation.status != "active":
        raise ValidationError(
            f"Budget reservation is not active (status: {reservation.status})",
            code="budget_reservation_not_active",
        )
    reservation.status = "consumed"
    reservation.updated_at = utcnow()
    event = AgentUsageEvent(
        campaign_id=reservation.campaign_id,
        session_id=reservation.session_id,
        grant_id=reservation.grant_id,
        reservation_id=reservation.id,
        dimension=reservation.dimension,
        amount=actual_amount,
        reason=reason or reservation.reason,
    )
    db.add(event)
    db.flush()
    if commit:
        db.commit()
    return reservation


def release_reservation(
    db: Session, *, reservation_id: str, commit: bool = True
) -> AgentBudgetReservation:
    reservation = db.get(AgentBudgetReservation, reservation_id)
    if reservation is None:
        raise NotFoundError(
            f"Budget reservation '{reservation_id}' not found",
            code="budget_reservation_not_found",
        )
    if reservation.status == "active":
        reservation.status = "released"
        reservation.updated_at = utcnow()
        db.flush()
    if commit:
        db.commit()
    return reservation


def record_usage(
    db: Session,
    *,
    grant_id: str,
    dimension: str,
    amount: int,
    reason: str | None = None,
    commit: bool = True,
) -> AgentUsageEvent:
    _validate_dimension(dimension)
    _validate_amount(amount)
    grant = db.get(AgentBudgetGrant, grant_id)
    if grant is None:
        raise NotFoundError(
            f"Budget grant '{grant_id}' not found",
            code="agent_budget_grant_not_found",
        )
    event = AgentUsageEvent(
        campaign_id=grant.campaign_id,
        session_id=grant.session_id,
        grant_id=grant.id,
        dimension=dimension,
        amount=amount,
        reason=reason,
    )
    db.add(event)
    db.flush()
    if commit:
        db.commit()
    return event


def grant_usage_summary(
    db: Session, *, grant: AgentBudgetGrant
) -> dict[str, dict[str, int | None]]:
    summary: dict[str, dict[str, int | None]] = {}
    for dimension, field in LIMIT_FIELD_BY_DIMENSION.items():
        limit_value = getattr(grant, field)
        used, reserved = _usage_and_reserved(db, grant=grant, dimension=dimension)
        remaining = (
            None
            if limit_value is None
            else int(limit_value) - used - reserved
        )
        summary[dimension] = {
            "limit": int(limit_value) if limit_value is not None else None,
            "used": used,
            "reserved": reserved,
            "remaining": remaining,
        }
    return summary


def child_limits_within_parent(
    *,
    requested: AgentBudgetLimits | None,
    parent: AgentBudgetLimits,
) -> AgentBudgetLimits:
    resolved: dict[str, int | None] = {}
    requested_dict = requested.model_dump() if requested is not None else {}
    parent_dict = parent.model_dump()
    for field in ALL_LIMIT_FIELDS:
        parent_limit = parent_dict.get(field)
        child_limit = requested_dict.get(field)
        if child_limit is None:
            resolved[field] = parent_limit
        elif parent_limit is not None and child_limit > parent_limit:
            raise ValidationError(
                f"Child budget {field}={child_limit} exceeds parent limit {parent_limit}",
                code="agent_budget_exceeds_parent",
            )
        else:
            resolved[field] = child_limit
    return AgentBudgetLimits.model_validate(resolved)



def effective_limit(
    db: Session, *, grant: AgentBudgetGrant, dimension: str
) -> int | None:
    _validate_dimension(dimension)
    field = LIMIT_FIELD_BY_DIMENSION[dimension]
    limits: list[int] = []
    for grant_id in _ancestor_ids(db, grant):
        item = db.get(AgentBudgetGrant, grant_id)
        if item is None:
            continue
        value = getattr(item, field)
        if value is not None:
            limits.append(int(value))
    return min(limits) if limits else None


def effective_limit_field(
    db: Session, *, grant: AgentBudgetGrant, field: str
) -> int | None:
    if field not in ALL_LIMIT_FIELDS:
        raise ValidationError(
            f"Unknown budget limit field '{field}'", code="invalid_budget_dimension"
        )
    values: list[int] = []
    for grant_id in _ancestor_ids(db, grant):
        item = db.get(AgentBudgetGrant, grant_id)
        if item is None:
            continue
        value = getattr(item, field)
        if value is not None:
            values.append(int(value))
    return min(values) if values else None
