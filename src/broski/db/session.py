"""Database engine and session factory helpers."""

from __future__ import annotations

from typing import Any

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker, with_loader_criteria
from sqlalchemy.pool import StaticPool

from broski.core.config import Settings
from broski.db.assessment_context import current_assessment_context
from broski.db.audit_triggers import (
    AUDIT_TRIGGER_STATEMENTS,
    POSTGRES_AUDIT_TRIGGER_STATEMENTS,
)


def resolve_database_url(settings: Settings) -> str:
    if settings.app.database_url:
        return settings.app.database_url
    db_path = (settings.app.data_dir / "broski.db").resolve()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return f"sqlite+pysqlite:///{db_path}"


def create_db_engine(settings: Settings) -> Engine:
    url = resolve_database_url(settings)
    kwargs: dict[str, Any] = {}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
        if ":memory:" in url:
            kwargs["poolclass"] = StaticPool

    engine = create_engine(url, **kwargs)

    if url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def _configure_sqlite(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.close()

    return engine


_EVENTS_REGISTERED = False


def _register_assessment_events() -> None:
    global _EVENTS_REGISTERED
    if _EVENTS_REGISTERED:
        return
    _EVENTS_REGISTERED = True

    @event.listens_for(Session, "do_orm_execute")
    def _filter_by_assessment(execute_state: Any) -> None:
        context = current_assessment_context()
        if context is None or not execute_state.is_select:
            return
        from broski.db.base import Base

        criteria = []
        for mapper in Base.registry.mappers:
            cls = mapper.class_
            if cls.__name__ == "AuditEvent":
                continue
            if hasattr(cls, "assessment_id"):
                criteria.append(
                    with_loader_criteria(
                        cls,
                        cls.assessment_id == context.assessment_id,
                        include_aliases=True,
                    )
                )
        if criteria:
            execute_state.statement = execute_state.statement.options(*criteria)

    def _infer_assessment_from_parents(session: Session, obj: Any) -> str | None:
        from broski.db import models as model_module

        parents = (
            ("campaign_id", "AgentCampaign"),
            ("session_id", "AgentSession"),
            ("grant_id", "AgentBudgetGrant"),
            ("plan_id", "AssessmentPlan"),
            ("loop_run_id", "LoopRun"),
            ("job_id", "Job"),
            ("finding_id", "Finding"),
            ("research_item_id", "ResearchItem"),
            ("validation_record_id", "ValidationRecord"),
        )
        for attr, model_name in parents:
            parent_id = getattr(obj, attr, None)
            if not parent_id:
                continue
            model = getattr(model_module, model_name)
            with session.no_autoflush:
                parent = session.get(model, parent_id)
            if parent is not None and getattr(parent, "assessment_id", None):
                return str(parent.assessment_id)
        return None


    @event.listens_for(Session, "before_flush")
    def _assign_and_guard_assessment(
        session: Session, _flush_context: Any, _instances: Any
    ) -> None:
        context = current_assessment_context()
        for obj in session.new:
            if not hasattr(obj, "assessment_id"):
                continue
            assessment_id = getattr(obj, "assessment_id", None)
            if context is not None and not assessment_id:
                assessment_id = context.assessment_id
                obj.assessment_id = assessment_id
            elif (
                context is not None
                and assessment_id
                and assessment_id != context.assessment_id
                and obj.__class__.__name__ != "AuditEvent"
            ):
                raise ValueError(
                    "Runtime object assessment_id does not match active assessment context"
                )
            elif not assessment_id and obj.__class__.__name__ != "AuditEvent":
                project_id = getattr(obj, "project_id", None)
                if project_id:
                    from sqlalchemy import select

                    from broski.db.models import Assessment

                    key = ("fallback_assessment", project_id)
                    cached = session.info.get(key)
                    if cached is None:
                        with session.no_autoflush:
                            cached = session.scalars(
                                select(Assessment.id)
                                .where(Assessment.project_id == project_id)
                                .order_by(Assessment.run_number.desc())
                                .limit(1)
                            ).first()
                        session.info[key] = cached
                    if not cached:
                        cached = _infer_assessment_from_parents(session, obj)
                    if cached:
                        obj.assessment_id = cached
                    else:
                        raise ValueError(
                            "Runtime object requires an Assessment before it can be saved"
                        )
                else:
                    inferred = _infer_assessment_from_parents(session, obj)
                    if inferred:
                        obj.assessment_id = inferred
                    else:
                        raise ValueError(
                            "Runtime object requires an Assessment before it can be saved"
                        )
        for obj in [*session.dirty, *session.deleted]:
            if not hasattr(obj, "assessment_id"):
                continue
            assessment_id = getattr(obj, "assessment_id", None)
            if context is not None and assessment_id and assessment_id != context.assessment_id:
                raise ValueError(
                    "Cross-assessment modification is not allowed"
                )


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    _register_assessment_events()
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def init_db(engine: Engine) -> None:
    from broski.db import models  # noqa: F401
    from broski.db.base import Base

    Base.metadata.create_all(engine)
    if engine.dialect.name == "sqlite":
        with engine.begin() as connection:
            for statement in AUDIT_TRIGGER_STATEMENTS:
                connection.execute(text(statement))
    elif engine.dialect.name == "postgresql":
        with engine.begin() as connection:
            for statement in POSTGRES_AUDIT_TRIGGER_STATEMENTS:
                connection.execute(text(statement))
