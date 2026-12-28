"""Database engine and session factory helpers."""

from __future__ import annotations

from typing import Any

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from broski.core.config import Settings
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


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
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
