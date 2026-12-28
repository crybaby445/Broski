"""SQLite job and loop queue worker loop."""

from __future__ import annotations

import logging
import threading

from sqlalchemy.orm import Session, sessionmaker

from broski.agents.loop import process_queued_loop_run
from broski.agents.providers import build_provider
from broski.core.config import Settings
from broski.db.models import utcnow
from broski.domain import jobs as job_service
from broski.domain import loops as loops_service
from broski.domain.audit import record_audit_event
from broski.tools.gateway import execute_job

logger = logging.getLogger("broski.worker")


class JobWorker:
    def __init__(self, settings: Settings, session_factory: sessionmaker[Session]) -> None:
        self._settings = settings
        self._session_factory = session_factory

    def run_once(self) -> bool:
        with self._session_factory() as session:
            loop_run = loops_service.claim_next_loop_run(session)
            if loop_run is not None:
                loop_run_id = loop_run.id
                try:
                    provider = None
                    try:
                        provider = build_provider(self._settings)
                    except Exception:
                        provider = None
                    process_queued_loop_run(
                        session,
                        settings=self._settings,
                        loop_run_id=loop_run_id,
                        actor_id="worker",
                        provider=provider,
                    )
                except Exception as exc:
                    logger.exception("Unhandled error while executing loop run %s", loop_run_id)
                    session.rollback()
                    self._mark_loop_unexpected_failure(
                        loop_run_id, f"{type(exc).__name__}: {exc}"
                    )
                return True

            job = job_service.claim_next_job(session)
            if job is None:
                return False
            job_id = job.id
            try:
                execute_job(session, settings=self._settings, job_id=job_id)
            except Exception:
                logger.exception("Unhandled error while executing job %s", job_id)
                session.rollback()
                self._mark_unexpected_failure(job_id)
            return True

    def _mark_loop_unexpected_failure(self, loop_run_id: str, error: str) -> None:
        with self._session_factory() as session:
            try:
                loops_service.mark_loop_failed(
                    session,
                    loop_run_id=loop_run_id,
                    actor_id="worker",
                    error=error,
                )
            except Exception:
                session.rollback()
                logger.exception("Could not mark loop run %s as failed", loop_run_id)

    def _mark_unexpected_failure(self, job_id: str) -> None:
        with self._session_factory() as session:
            try:
                job = job_service.get_job(session, job_id)
                job.status = "failed"
                job.error = "Unhandled worker error during job execution"
                job.finished_at = utcnow()
                session.flush()
                record_audit_event(
                    session,
                    actor_id="worker",
                    action="job.failed",
                    entity_type="job",
                    entity_id=job.id,
                    project_id=job.project_id,
                    details={"error": job.error},
                )
                session.commit()
            except Exception:
                session.rollback()
                logger.exception("Could not mark job %s as failed", job_id)

    def run_forever(self, stop_event: threading.Event) -> None:
        logger.info("Broski worker started")
        while not stop_event.is_set():
            try:
                processed = self.run_once()
            except Exception:
                logger.exception("Worker loop error")
                processed = False
            if not processed:
                stop_event.wait(self._settings.worker.poll_interval_seconds)
        logger.info("Broski worker stopped")
