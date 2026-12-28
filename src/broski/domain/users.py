"""Local user accounts, API keys, and role checks."""

from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.core.errors import BroskiError, NotFoundError, ValidationError
from broski.db.models import USER_ROLES, User
from broski.domain.audit import record_audit_event

USERNAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")


@dataclass(frozen=True)
class AuthContext:
    actor_id: str
    role: str
    auth_enabled: bool
    authenticated: bool
    user_id: str | None = None


def hash_api_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def _generate_api_key() -> str:
    return f"broski_{secrets.token_urlsafe(32)}"


def _normalize_username(value: str) -> str:
    username = value.strip().lower()
    if not USERNAME_PATTERN.match(username):
        raise ValidationError(
            "username must be 1-128 lowercase letters, digits, '.', '_' or '-'",
            code="invalid_username",
        )
    return username


def _normalize_role(value: str) -> str:
    role = value.strip().lower()
    if role not in USER_ROLES:
        raise ValidationError(
            f"role must be one of {list(USER_ROLES)}", code="invalid_role"
        )
    return role


def user_snapshot(user: User) -> dict[str, Any]:
    return {
        "id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "role": user.role,
        "active": user.active,
        "api_key_prefix": user.api_key_prefix,
    }


def get_user(session: Session, user_id: str) -> User:
    user = session.get(User, user_id)
    if user is None:
        raise NotFoundError(f"User '{user_id}' not found")
    return user


def list_users(session: Session) -> list[User]:
    return list(session.scalars(select(User).order_by(User.username)))


def get_user_by_username(session: Session, username: str) -> User | None:
    return session.scalars(select(User).where(User.username == username.strip().lower())).first()


def create_user(
    session: Session,
    *,
    actor_id: str,
    username: str,
    role: str = "operator",
    display_name: str | None = None,
) -> tuple[User, str]:
    normalized_username = _normalize_username(username)
    normalized_role = _normalize_role(role)
    if get_user_by_username(session, normalized_username) is not None:
        raise BroskiError(
            f"User '{normalized_username}' already exists",
            code="user_exists",
            status_code=409,
        )
    api_key = _generate_api_key()
    cleaned_display_name = (
        display_name.strip()
        if isinstance(display_name, str) and display_name.strip()
        else None
    )
    user = User(
        username=normalized_username,
        display_name=cleaned_display_name,
        role=normalized_role,
        api_key_hash=hash_api_key(api_key),
        api_key_prefix=api_key[:12],
        active=True,
    )
    session.add(user)
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="user.created",
        entity_type="user",
        entity_id=user.id,
        details=user_snapshot(user),
    )
    session.commit()
    return get_user(session, user.id), api_key


def _active_admin_count(session: Session, *, excluding_user_id: str) -> int:
    rows = session.scalars(
        select(User).where(
            User.role == "admin",
            User.active.is_(True),
            User.id != excluding_user_id,
        )
    )
    return len(list(rows))


def update_user(
    session: Session,
    *,
    actor_id: str,
    user_id: str,
    role: str | None = None,
    active: bool | None = None,
    display_name: str | None = None,
) -> User:
    user = get_user(session, user_id)
    new_role = _normalize_role(role) if role is not None else user.role
    new_active = active if active is not None else user.active
    removing_admin = user.role == "admin" and user.active and (
        new_role != "admin" or not new_active
    )
    if removing_admin and _active_admin_count(session, excluding_user_id=user.id) == 0:
        raise ValidationError(
            "Cannot remove or deactivate the last active admin", code="last_admin"
        )
    user.role = new_role
    user.active = new_active
    if display_name is not None:
        cleaned = display_name.strip()
        user.display_name = cleaned or None
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="user.updated",
        entity_type="user",
        entity_id=user.id,
        details=user_snapshot(user),
    )
    session.commit()
    return get_user(session, user.id)


def rotate_api_key(session: Session, *, actor_id: str, user_id: str) -> tuple[User, str]:
    user = get_user(session, user_id)
    api_key = _generate_api_key()
    user.api_key_hash = hash_api_key(api_key)
    user.api_key_prefix = api_key[:12]
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="user.key_rotated",
        entity_type="user",
        entity_id=user.id,
        details=user_snapshot(user),
    )
    session.commit()
    return get_user(session, user.id), api_key


def authenticate_api_key(session: Session, api_key: str) -> User | None:
    key = api_key.strip()
    if not key:
        return None
    user = session.scalars(
        select(User).where(User.api_key_hash == hash_api_key(key))
    ).first()
    if user is None or not user.active:
        return None
    return user


def context_from_user(user: User) -> AuthContext:
    return AuthContext(
        actor_id=user.username,
        role=user.role,
        auth_enabled=True,
        authenticated=True,
        user_id=user.id,
    )
