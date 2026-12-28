# Future Multi-User Path

Broski v1 is local-first: one operator on `127.0.0.1`, SQLite, local artifact files, and
an inline worker thread (or `broski --worker`). The code keeps seams so a shared
multi-user deployment can be added without rewriting domain logic.

## Existing seams

- **Actor context:** every domain service takes `actor_id`; API uses `X-Actor-Id` header
  (default `local-operator`). Audit events record the actor.
- **Database:** SQLAlchemy 2 models and Alembic migrations; `Settings.app.database_url`
  already accepts a non-SQLite URL. `create_db_engine` isolates SQLite-specific setup
  (foreign keys, `busy_timeout`, triggers).
- **Session lifecycle:** FastAPI dependency yields `Session` from
  `app.state.session_factory`.
- **Job queue:** jobs/approvals are database rows; worker claims `queued` rows and
  transitions state. No in-memory queue coupling.
- **Artifacts:** evidence and authorization documents are stored through service helpers
  using `data_dir` and relative paths; hashes and paths are persisted in DB.
- **Audit:** append-only at ORM and SQLite trigger levels; `project_id` is retained as a
  string so history survives project deletion.
- **Configuration:** environment/YAML overrides; local-only defaults bind to loopback.

## Required work for a shared deployment

1. **Database (Postgres):**
   - Move from SQLite to Postgres via `BROSKI_APP__DATABASE_URL`.
   - Replace SQLite PRAGMA setup and port audit triggers as PL/pgSQL rules/triggers or
     rely on DB roles (revoke UPDATE/DELETE on `audit_events` from app role).
   - Review JSON columns (`JSONB`) and index strategy for findings/reports.
   - Run Alembic migrations as a deployment step rather than `create_all` on startup.

2. **Authentication and RBAC:**
   - Add auth middleware/session/JWT; replace `get_actor_id` local header trust with
     authenticated principal.
   - Add organisation/team/project membership tables and roles
     (admin/operator/reviewer/viewer); enforce project-level access in one dependency
     layer and in services.
   - Enforce separation of duties: requester cannot approve their own jobs/reports;
     reviewer role required for `approve`/`publish`; scope/authorization changes require
     admin/owner role.
   - Populate nullable `owner_id` fields and add `actor_id` foreign keys.
   - CSRF protection for browser forms, secure cookies, HTTPS termination, CORS policy.

3. **Job queue and workers:**
   - Move claiming to a real queue (Postgres `SKIP LOCKED`, Redis/Celery/RQ) with leases,
     heartbeats, retries with backoff, and stuck-job recovery.
   - Run workers as separate containers with restricted network egress and tool
     binaries; mount per-job ephemeral workspaces.
   - Add worker authentication/authorization; policy recheck already runs at execution
     and remains mandatory.
   - Consider sandbox/container execution for external scanners (nuclei/katana).

4. **Artifact storage:**
   - Abstract local `data_dir` artifacts behind an object-store interface (S3-compatible)
     with server-side encryption, key-per-project, retention policy, and checksum
     verification against stored SHA-256.
   - Signed URLs for report/document downloads with authorization checks.

5. **Multi-tenant security:**
   - Per-project egress/scope isolation, rate limits, and quotas (jobs, LLM budgets,
     storage).
   - Central secrets manager for LLM API keys; per-tenant provider config if required.
   - Backups, audit export to SIEM/WORM storage, and monitoring/alerting.

## Not in v1

Multi-user auth/RBAC, hosted deployment, external job queue, object storage, and
containerized scanner sandboxing are intentionally deferred. The local APIs and domain
services are the boundary to preserve when implementing them.
