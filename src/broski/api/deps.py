"""FastAPI dependency helpers."""

from __future__ import annotations

from collections.abc import Iterator

from fastapi import Depends, Header, Request
from sqlalchemy.orm import Session, sessionmaker

from broski.agents.providers import LLMProvider, build_provider
from broski.core.config import Settings


def get_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def get_session(request: Request) -> Iterator[Session]:
    factory: sessionmaker[Session] = request.app.state.session_factory
    session = factory()
    try:
        yield session
    finally:
        session.close()


def get_actor_id(
    request: Request,
    x_actor_id: str | None = Header(default=None, alias="X-Actor-Id"),
) -> str:
    auth = getattr(request.state, "auth", None)
    if auth is not None:
        return str(auth.actor_id)
    if x_actor_id and x_actor_id.strip():
        return x_actor_id.strip()[:128]
    return "local-operator"


def get_llm_provider(settings: Settings = Depends(get_settings)) -> LLMProvider:
    return build_provider(settings)
