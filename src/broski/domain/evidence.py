"""Evidence artifact storage with content hashing."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from broski.core.errors import NotFoundError
from broski.db.models import Evidence, utcnow


def _safe_filename(name: str) -> str:
    raw_name = Path(name or "evidence.bin").name.strip()
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", raw_name).strip("._")
    return cleaned or "evidence.bin"


def create_evidence(
    session: Session,
    *,
    project_id: str,
    job_id: str | None,
    kind: str,
    filename: str,
    content: bytes,
    data_dir: Path,
    details: dict[str, Any] | None = None,
) -> Evidence:
    evidence_id = str(uuid4())
    safe_name = _safe_filename(filename)
    relative_path = (
        Path("artifacts")
        / "projects"
        / project_id
        / "evidence"
        / evidence_id
        / safe_name
    )
    destination = data_dir / relative_path
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(content)

    evidence = Evidence(
        id=evidence_id,
        project_id=project_id,
        job_id=job_id,
        kind=kind,
        filename=safe_name,
        artifact_path=relative_path.as_posix(),
        sha256=hashlib.sha256(content).hexdigest(),
        size_bytes=len(content),
        details=details or {},
        validation_status="unvalidated",
        created_at=utcnow(),
    )
    session.add(evidence)
    session.flush()
    return evidence


def list_evidence(session: Session, *, project_id: str | None = None) -> list[Evidence]:
    stmt = select(Evidence).order_by(Evidence.created_at.desc())
    if project_id is not None:
        stmt = stmt.where(Evidence.project_id == project_id)
    return list(session.scalars(stmt))


def get_evidence(session: Session, evidence_id: str) -> Evidence:
    evidence = session.get(Evidence, evidence_id)
    if evidence is None:
        raise NotFoundError(f"Evidence '{evidence_id}' not found")
    return evidence
