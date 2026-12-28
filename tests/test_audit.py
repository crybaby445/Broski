from __future__ import annotations

import pytest
from sqlalchemy.orm import Session

from broski.db.models import AuditLogImmutableError
from broski.domain.audit import list_audit_events
from broski.domain.projects import create_project


def test_audit_events_are_append_only(session: Session) -> None:
    project = create_project(session, actor_id="tester", name="Audit Test")
    events = list_audit_events(session, project_id=project.id)
    assert len(events) == 1

    events[0].action = "tampered"
    with pytest.raises(AuditLogImmutableError):
        session.commit()
    session.rollback()

    fresh_events = list_audit_events(session, project_id=project.id)
    assert fresh_events[0].action == "project.created"

    with pytest.raises(AuditLogImmutableError):
        session.delete(fresh_events[0])
        session.commit()
    session.rollback()
