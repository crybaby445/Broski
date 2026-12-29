"""SQLite job and loop queue worker loop."""

from __future__ import annotations

import logging
import os
import threading
from uuid import uuid4

from sqlalchemy.orm import Session, sessionmaker

from broski.agents.loop import process_queued_loop_run
from broski.agents.master import process_queued_plan
from broski.agents.providers import build_provider
from broski.core.config import Settings
from broski.db.assessment_context import use_assessment_context
from broski.db.models import Assessment, utcnow
from broski.domain import assessments as assessments_service
from broski.domain import jobs as job_service
from broski.domain import loops as loops_service
from broski.domain import plans as plans_service
from broski.domain.audit import record_audit_event
from broski.tools.gateway import execute_job

logger = logging.getLogger("broski.worker")


class JobWorker:
    def __init__(
        self,
        settings: Settings,
        session_factory: sessionmaker[Session],
        worker_id: str | None = None,
    ) -> None:
        self._settings = settings
        self._session_factory = session_factory
        self._worker_id = worker_id or f"worker-{os.getpid()}-{uuid4().hex[:8]}"

    def run_once(self) -> bool:
        with self._session_factory() as session:
            plans_service.recover_expired_plans(session)
            plan_run = plans_service.claim_next_plan(
                session,
                worker_id=self._worker_id,
                lease_seconds=self._settings.worker.lease_seconds,
            )
            if plan_run is not None:
                plan_id = plan_run.id
                stop_heartbeat = threading.Event()
                heartbeat_thread = threading.Thread(
                    target=self._heartbeat_plan_loop,
                    args=(plan_id, stop_heartbeat),
                    daemon=True,
                    name=f"broski-plan-heartbeat-{plan_id[:8]}",
                )
                heartbeat_thread.start()
                try:
                    provider = None
                    try:
                        provider = build_provider(self._settings)
                    except Exception:
                        provider = None
                    assessment = session.get(Assessment, plan_run.assessment_id)
                    if assessment is not None:
                        with use_assessment_context(
                            assessments_service.assessment_context_for(assessment)
                        ):
                            process_queued_plan(
                                session,
                                settings=self._settings,
                                plan_id=plan_id,
                                actor_id="worker",
                                provider=provider,
                            )
                    else:
                        process_queued_plan(
                            session,
                            settings=self._settings,
                            plan_id=plan_id,
                            actor_id="worker",
                            provider=provider,
                        )
                except Exception as exc:
                    logger.exception("Unhandled error while executing plan %s", plan_id)
                    session.rollback()
                    self._mark_plan_unexpected_failure(
                        plan_id, f"{type(exc).__name__}: {exc}"
                    )
                finally:
                    stop_heartbeat.set()
                    heartbeat_thread.join(timeout=1.0)
                return True

            loop_run = loops_service.claim_next_loop_run(session)
            if loop_run is not None:
                loop_run_id = loop_run.id
                try:
                    provider = None
                    try:
                        provider = build_provider(self._settings)
                    except Exception:
                        provider = None
                    assessment = session.get(Assessment, loop_run.assessment_id)
                    if assessment is not None:
                        with use_assessment_context(
                            assessments_service.assessment_context_for(assessment)
                        ):
                            process_queued_loop_run(
                                session,
                                settings=self._settings,
                                loop_run_id=loop_run_id,
                                actor_id="worker",
                                provider=provider,
                            )
                    else:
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
                assessment = session.get(Assessment, job.assessment_id)
                if assessment is not None:
                    with use_assessment_context(
                        assessments_service.assessment_context_for(assessment)
                    ):
                        execute_job(session, settings=self._settings, job_id=job_id)
                else:
                    execute_job(session, settings=self._settings, job_id=job_id)
            except Exception:
                logger.exception("Unhandled error while executing job %s", job_id)
                session.rollback()
                self._mark_unexpected_failure(job_id)
            return True

    def _heartbeat_plan_loop(self, plan_id: str, stop_event: threading.Event) -> None:
        interval = self._settings.worker.heartbeat_interval_seconds
        while not stop_event.wait(interval):
            with self._session_factory() as session:
                try:
                    still_owned = plans_service.heartbeat_plan(
                        session,
                        plan_id=plan_id,
                        worker_id=self._worker_id,
                        lease_seconds=self._settings.worker.lease_seconds,
                    )
                except Exception:
                    session.rollback()
                    logger.exception("Plan heartbeat failed for %s", plan_id)
                    continue
                if not still_owned:
                    return

    def _mark_plan_unexpected_failure(self, plan_id: str, error: str) -> None:
        with self._session_factory() as session:
            try:
                plans_service.mark_plan_failed(
                    session,
                    plan_id=plan_id,
                    actor_id="worker",
                    error=error,
                )
            except Exception:
                session.rollback()
                logger.exception("Could not mark plan %s as failed", plan_id)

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
