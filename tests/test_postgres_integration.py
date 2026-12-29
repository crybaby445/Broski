from __future__ import annotations

import os
import subprocess
import sys
import threading
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker

from broski.agents.contracts import AgentBudgetLimits
from broski.core.config import AppSettings, Settings, WorkerSettings
from broski.db.models import AuditEvent
from broski.db.session import create_db_engine, create_session_factory, init_db
from broski.domain import agent_budgets as budgets_service
from broski.domain import agent_campaigns as campaigns_service
from broski.domain import agent_messages as messages_service
from broski.domain.projects import create_project

pytestmark = pytest.mark.postgres

POSTGRES_URL_ENV = "BROSKI_TEST_POSTGRES_URL"
REPO_ROOT = Path(__file__).resolve().parents[1]


def _base_postgres_url() -> str:
    url = os.environ.get(POSTGRES_URL_ENV)
    if not url:
        pytest.skip(f"{POSTGRES_URL_ENV} is not set")
    if not url.startswith("postgresql"):
        pytest.fail(f"{POSTGRES_URL_ENV} must be a PostgreSQL SQLAlchemy URL")
    return url


@pytest.fixture
def pg_database() -> Iterator[str]:
    base_url = _base_postgres_url()
    database_name = f"broski_test_{uuid.uuid4().hex[:12]}"
    admin_engine = create_engine(base_url, isolation_level="AUTOCOMMIT")
    with admin_engine.connect() as connection:
        connection.execute(text(f'CREATE DATABASE "{database_name}"'))
    database_url = (
        make_url(base_url).set(database=database_name).render_as_string(hide_password=False)
    )
    try:
        yield database_url
    finally:
        with admin_engine.connect() as connection:
            connection.execute(
                text(f'DROP DATABASE IF EXISTS "{database_name}" WITH (FORCE)')
            )
        admin_engine.dispose()


def _run_alembic_upgrade(database_url: str, data_dir: Path) -> None:
    env = os.environ.copy()
    env["BROSKI_DISABLE_DOTENV"] = "1"
    env["BROSKI_APP__DATABASE_URL"] = database_url
    env["BROSKI_APP__DATA_DIR"] = str(data_dir)
    completed = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr


def _alembic_heads() -> set[str]:
    config = AlembicConfig(str(REPO_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(REPO_ROOT / "alembic"))
    script = ScriptDirectory.from_config(config)
    return set(script.get_heads())


def _assert_postgres_audit_trigger(engine: Engine, schema: str = "public") -> None:
    with engine.connect() as connection:
        trigger_name = connection.execute(
            text(
                """
                SELECT t.tgname
                FROM pg_trigger AS t
                JOIN pg_class AS c ON c.oid = t.tgrelid
                JOIN pg_namespace AS n ON n.oid = c.relnamespace
                WHERE n.nspname = :schema
                  AND c.relname = 'audit_events'
                  AND t.tgname = 'audit_events_no_write'
                  AND NOT t.tgisinternal
                """
            ),
            {"schema": schema},
        ).scalar_one_or_none()
    assert trigger_name == "audit_events_no_write"


def _assert_audit_write_blocked(engine: Engine, statement: str) -> None:
    with pytest.raises(DBAPIError) as excinfo, engine.begin() as connection:
        connection.execute(text(statement))
    assert "append-only" in str(excinfo.value).lower()


@pytest.mark.postgres
def test_postgres_alembic_upgrade_head_and_audit_trigger(
    pg_database: str, tmp_path: Path
) -> None:
    _run_alembic_upgrade(pg_database, tmp_path / "data")
    engine = create_engine(pg_database)
    try:
        heads = _alembic_heads()
        with engine.connect() as connection:
            version = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert version in heads
        _assert_postgres_audit_trigger(engine)
        with engine.connect() as connection:
            for table_name in (
                "agent_campaigns",
                "agent_sessions",
                "agent_actions",
                "agent_budget_grants",
                "agent_budget_reservations",
                "agent_usage_events",
                "agent_messages",
                "agent_blackboard",
                "entity_links",
            ):
                regclass = connection.execute(
                    text("SELECT to_regclass(:name)"),
                    {"name": f"public.{table_name}"},
                ).scalar_one()
                assert regclass == table_name
            column_name = connection.execute(
                text(
                    """
                    SELECT column_name
                    FROM information_schema.columns
                    WHERE table_schema = 'public'
                      AND table_name = 'plan_tasks'
                      AND column_name = 'agent_session_id'
                    """
                )
            ).scalar_one()
            assert column_name == "agent_session_id"
            action_columns = set(
                connection.execute(
                    text(
                        """
                        SELECT column_name
                        FROM information_schema.columns
                        WHERE table_schema = 'public'
                          AND table_name = 'agent_actions'
                        """
                    )
                ).scalars()
            )
            assert {"tool_job_id", "approval_request_id"}.issubset(action_columns)

        factory: sessionmaker[Session] = create_session_factory(engine)
        with factory() as session:
            project = create_project(session, actor_id="tester", name="Postgres Audit")
            session.commit()
            events = (
                session.query(AuditEvent)
                .filter(AuditEvent.project_id == project.id)
                .all()
            )
            assert len(events) == 1
            event_id = events[0].id

        _assert_audit_write_blocked(
            engine, f"UPDATE audit_events SET action = 'tampered' WHERE id = {event_id}"
        )
        _assert_audit_write_blocked(
            engine, f"DELETE FROM audit_events WHERE id = {event_id}"
        )
    finally:
        engine.dispose()


@pytest.mark.postgres
def test_postgres_init_db_triggers_and_app_connectivity(
    pg_database: str, tmp_path: Path
) -> None:
    settings = Settings(
        app=AppSettings(data_dir=tmp_path / "data", database_url=pg_database),
        worker=WorkerSettings(inline=False),
    )
    engine = create_db_engine(settings)
    try:
        init_db(engine)
        _assert_postgres_audit_trigger(engine)
        factory = create_session_factory(engine)
        with factory() as session:
            project = create_project(session, actor_id="tester", name="PG Init")
            session.commit()
            assert project.id
        _assert_audit_write_blocked(
            engine, "UPDATE audit_events SET action = 'tampered'"
        )
    finally:
        engine.dispose()


@pytest.mark.postgres
def test_postgres_row_lock_skip_locked_primitive(pg_database: str) -> None:
    engine = create_engine(pg_database)
    try:
        with engine.begin() as connection:
            connection.execute(text("CREATE TABLE lock_probe (id integer PRIMARY KEY)"))
            connection.execute(text("INSERT INTO lock_probe (id) VALUES (1), (2)"))

        first_connection = engine.connect()
        second_connection = engine.connect()
        try:
            first_tx = first_connection.begin()
            first_row = first_connection.execute(
                text(
                    "SELECT id FROM lock_probe ORDER BY id "
                    "FOR UPDATE SKIP LOCKED LIMIT 1"
                )
            ).scalar_one()
            second_tx = second_connection.begin()
            second_row = second_connection.execute(
                text(
                    "SELECT id FROM lock_probe ORDER BY id "
                    "FOR UPDATE SKIP LOCKED LIMIT 1"
                )
            ).scalar_one()
            assert first_row == 1
            assert second_row == 2
            second_tx.rollback()
            first_tx.rollback()
        finally:
            second_connection.close()
            first_connection.close()
    finally:
        engine.dispose()


def _postgres_runtime_setup(
    pg_database: str,
    tmp_path: Path,
    *,
    max_tokens: int = 100,
) -> tuple[Engine, sessionmaker[Session], str, str]:
    settings = Settings(
        app=AppSettings(data_dir=tmp_path / "data", database_url=pg_database),
        worker=WorkerSettings(inline=False),
    )
    engine = create_db_engine(settings)
    init_db(engine)
    factory: sessionmaker[Session] = create_session_factory(engine)
    with factory() as session:
        project = create_project(session, actor_id="tester", name="PG Runtime Lab")
        session.commit()
        campaign = campaigns_service.create_campaign(
            session,
            project_id=project.id,
            actor_id="tester",
            objective="Postgres runtime test",
            budget_limits=AgentBudgetLimits(
                max_turns=5,
                max_tool_calls=2,
                max_tokens=max_tokens,
                max_runtime_seconds=60,
                max_child_agents=0,
                max_delegation_depth=0,
                max_concurrent_tasks=1,
            ),
        )
        return engine, factory, project.id, campaign.id


@pytest.mark.postgres
def test_postgres_claim_next_agent_session_skips_locked_rows(
    pg_database: str, tmp_path: Path
) -> None:
    engine, factory, _project_id, campaign_id = _postgres_runtime_setup(
        pg_database, tmp_path
    )
    try:
        with factory() as setup_session:
            for index in range(2):
                campaigns_service.create_agent_session(
                    setup_session,
                    campaign_id=campaign_id,
                    actor_id="tester",
                    agent_definition_id="bounded_agent",
                    goal=f"PG session {index}",
                )
        first_db = factory()
        second_db = factory()
        try:
            first = campaigns_service.claim_next_agent_session(
                first_db, worker_id="worker-1", commit=False
            )
            assert first is not None
            second = campaigns_service.claim_next_agent_session(
                second_db, worker_id="worker-2", commit=False
            )
            assert second is not None
            assert first.id != second.id
            first_db.commit()
            second_db.commit()
        finally:
            first_db.close()
            second_db.close()
        with factory() as check_session:
            sessions = campaigns_service.list_sessions(
                check_session, campaign_id=campaign_id
            )
            assert {item.lease_owner for item in sessions} == {
                "worker-1",
                "worker-2",
            }
    finally:
        engine.dispose()


@pytest.mark.postgres
def test_postgres_budget_reservation_row_lock_serializes(
    pg_database: str, tmp_path: Path
) -> None:
    engine, factory, _project_id, campaign_id = _postgres_runtime_setup(
        pg_database, tmp_path, max_tokens=10
    )
    try:
        with factory() as setup_session:
            agent_session = campaigns_service.create_agent_session(
                setup_session,
                campaign_id=campaign_id,
                actor_id="tester",
                agent_definition_id="bounded_agent",
                goal="Budget lock session",
            )
            grant = budgets_service.get_session_grant(setup_session, agent_session.id)
            grant_id = grant.id

        reserved_event = threading.Event()
        release_event = threading.Event()
        thread_errors: list[Exception] = []

        def reserve_first() -> None:
            thread_db = factory()
            try:
                budgets_service.reserve_budget(
                    thread_db,
                    grant_id=grant_id,
                    dimension="tokens",
                    amount=7,
                    reason="first",
                    commit=False,
                )
                reserved_event.set()
                release_event.wait(timeout=10)
                thread_db.commit()
            except Exception as exc:  # pragma: no cover - diagnostic path
                thread_errors.append(exc)
                reserved_event.set()
            finally:
                thread_db.close()

        worker = threading.Thread(target=reserve_first)
        worker.start()
        try:
            assert reserved_event.wait(timeout=10)
            assert not thread_errors
            timer = threading.Timer(0.3, release_event.set)
            timer.start()
            second_db = factory()
            try:
                with pytest.raises(budgets_service.BudgetExceededError) as exc_info:
                    budgets_service.reserve_budget(
                        second_db,
                        grant_id=grant_id,
                        dimension="tokens",
                        amount=5,
                        reason="second",
                        commit=True,
                    )
                assert exc_info.value.remaining == 3
            finally:
                second_db.close()
                timer.cancel()
                release_event.set()
        finally:
            release_event.set()
            worker.join(timeout=10)
        assert not thread_errors
        with factory() as check_session:
            summary = budgets_service.grant_usage_summary(
                check_session,
                grant=budgets_service.get_session_grant(check_session, agent_session.id),
            )
            assert summary["tokens"]["reserved"] == 7
            assert summary["tokens"]["used"] == 0
    finally:
        engine.dispose()


@pytest.mark.postgres
def test_postgres_claim_pending_messages_skip_locked(
    pg_database: str, tmp_path: Path
) -> None:
    engine, factory, _project_id, campaign_id = _postgres_runtime_setup(
        pg_database, tmp_path
    )
    try:
        with factory() as setup_session:
            sender = campaigns_service.create_agent_session(
                setup_session,
                campaign_id=campaign_id,
                actor_id="tester",
                agent_definition_id="bounded_agent",
                goal="Sender",
            )
            recipient = campaigns_service.create_agent_session(
                setup_session,
                campaign_id=campaign_id,
                actor_id="tester",
                agent_definition_id="bounded_agent",
                goal="Recipient",
            )
            sender_id = sender.id
            recipient_id = recipient.id
            for index in range(2):
                messages_service.send_message(
                    setup_session,
                    campaign_id=campaign_id,
                    from_session_id=sender_id,
                    to_session_id=recipient_id,
                    kind="status",
                    payload={"index": index},
                    idempotency_key=f"pg-msg-{index}",
                    actor_id="tester",
                )
        first_db = factory()
        second_db = factory()
        try:
            first_claim = messages_service.claim_pending_messages(
                first_db,
                session_id=recipient_id,
                limit=1,
                actor_id="worker-1",
                commit=False,
            )
            assert len(first_claim) == 1
            second_claim = messages_service.claim_pending_messages(
                second_db,
                session_id=recipient_id,
                limit=1,
                actor_id="worker-2",
                commit=False,
            )
            assert len(second_claim) == 1
            assert first_claim[0].id != second_claim[0].id
            first_db.commit()
            second_db.commit()
        finally:
            first_db.close()
            second_db.close()
        with factory() as check_session:
            messages = messages_service.list_messages(
                check_session, campaign_id=campaign_id
            )
            assert len(messages) == 2
            assert all(item.status == "delivered" for item in messages)
    finally:
        engine.dispose()


@pytest.mark.postgres
def test_postgres_budget_reservation_concurrent_race(
    pg_database: str, tmp_path: Path
) -> None:
    engine, factory, _project_id, campaign_id = _postgres_runtime_setup(
        pg_database, tmp_path, max_tokens=10
    )
    try:
        with factory() as setup_session:
            agent_session = campaigns_service.create_agent_session(
                setup_session,
                campaign_id=campaign_id,
                actor_id="tester",
                agent_definition_id="bounded_agent",
                goal="Reservation race",
            )
            grant_id = budgets_service.get_session_grant(
                setup_session, agent_session.id
            ).id
            session_id = agent_session.id

        barrier = threading.Barrier(3)
        lock = threading.Lock()
        successes: list[str] = []
        denials: list[int] = []
        unexpected: list[Exception] = []

        def reserve_worker() -> None:
            worker_db = factory()
            try:
                barrier.wait(timeout=10)
                try:
                    reservation = budgets_service.reserve_budget(
                        worker_db,
                        grant_id=grant_id,
                        dimension="tokens",
                        amount=6,
                        reason="race",
                        commit=True,
                    )
                    with lock:
                        successes.append(reservation.id)
                except budgets_service.BudgetExceededError as exc:
                    with lock:
                        denials.append(exc.remaining)
            except Exception as exc:  # pragma: no cover - diagnostic
                with lock:
                    unexpected.append(exc)
            finally:
                worker_db.close()

        workers = [threading.Thread(target=reserve_worker) for _ in range(3)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=15)
        assert not unexpected
        assert len(successes) == 1
        assert len(denials) == 2
        with factory() as check_session:
            summary = budgets_service.grant_usage_summary(
                check_session,
                grant=budgets_service.get_session_grant(check_session, session_id),
            )
            assert summary["tokens"]["reserved"] == 6
            assert summary["tokens"]["used"] == 0
            assert summary["tokens"]["remaining"] == 4
    finally:
        engine.dispose()


@pytest.mark.postgres
def test_postgres_idempotent_message_send_race(
    pg_database: str, tmp_path: Path
) -> None:
    engine, factory, _project_id, campaign_id = _postgres_runtime_setup(
        pg_database, tmp_path
    )
    try:
        with factory() as setup_session:
            sender = campaigns_service.create_agent_session(
                setup_session,
                campaign_id=campaign_id,
                actor_id="tester",
                agent_definition_id="bounded_agent",
                goal="Race sender",
            )
            recipient = campaigns_service.create_agent_session(
                setup_session,
                campaign_id=campaign_id,
                actor_id="tester",
                agent_definition_id="bounded_agent",
                goal="Race recipient",
            )
            sender_id = sender.id
            recipient_id = recipient.id

        barrier = threading.Barrier(2)
        lock = threading.Lock()
        message_ids: list[str] = []
        unexpected: list[Exception] = []

        def send_worker() -> None:
            worker_db = factory()
            try:
                barrier.wait(timeout=10)
                message = messages_service.send_message(
                    worker_db,
                    campaign_id=campaign_id,
                    from_session_id=sender_id,
                    to_session_id=recipient_id,
                    kind="status",
                    payload={"race": True},
                    idempotency_key="race-idem-key",
                    actor_id="tester",
                )
                with lock:
                    message_ids.append(message.id)
            except Exception as exc:  # pragma: no cover - diagnostic
                with lock:
                    unexpected.append(exc)
            finally:
                worker_db.close()

        workers = [threading.Thread(target=send_worker) for _ in range(2)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=15)
        assert not unexpected
        assert len(message_ids) == 2
        assert len(set(message_ids)) == 1
        with factory() as check_session:
            messages = messages_service.list_messages(
                check_session, campaign_id=campaign_id
            )
            assert len(messages) == 1
            assert messages[0].id == message_ids[0]
    finally:
        engine.dispose()
