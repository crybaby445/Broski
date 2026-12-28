from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from broski.api.app import create_app
from broski.core.config import AppSettings, Settings, WorkerSettings
from broski.db.session import create_db_engine, create_session_factory, init_db
from broski.tools.worker import JobWorker


@pytest.fixture(autouse=True)
def _disable_dotenv(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BROSKI_DISABLE_DOTENV", "1")


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        app=AppSettings(
            data_dir=tmp_path / "data",
            database_url=f"sqlite+pysqlite:///{tmp_path / 'test.db'}",
        ),
        worker=WorkerSettings(inline=False),
    )


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    app = create_app(settings)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def session(settings: Settings) -> Iterator[Session]:
    engine = create_db_engine(settings)
    init_db(engine)
    factory: sessionmaker[Session] = create_session_factory(engine)
    with factory() as db_session:
        yield db_session
    engine.dispose()


@pytest.fixture
def worker(settings: Settings) -> Iterator[JobWorker]:
    engine = create_db_engine(settings)
    init_db(engine)
    factory: sessionmaker[Session] = create_session_factory(engine)
    yield JobWorker(settings, factory)
    engine.dispose()
