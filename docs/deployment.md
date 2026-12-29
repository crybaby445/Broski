# Deployment guide

This guide covers the supported deployment path beyond the default local SQLite mode.

## Default local mode

- SQLite database at `data/broski.db`, artifacts under `data/artifacts/`.
- `auth.enabled: false` keeps the local-operator behavior.
- Bind to loopback by default (`127.0.0.1:8000`).

## PostgreSQL

PostgreSQL support uses SQLAlchemy's `postgresql+psycopg://` driver. Install the optional
extra and point `database_url` at the server:

```bash
uv sync --extra postgres

export BROSKI_APP__DATABASE_URL="postgresql+psycopg://broski:strong-password@db:5432/broski"
uv run alembic upgrade head
uv run broski
```

- Run `uv run alembic upgrade head` before starting the app.
- Audit append-only triggers are created for PostgreSQL by migration
  `postgres_audit_001` (and by `init_db` on startup as a fallback).
- Existing SQLite data is not migrated automatically; export/import or script a migration
  if you move an existing database.
- The application uses a DB-backed worker queue. For production, run one dedicated
  `uv run broski --worker` process (or keep inline worker enabled for a single instance);
  external queue support (Redis/RQ/Celery-style) is not implemented yet.
- Artifacts and evidence remain on local filesystem/volume storage under
  `data/artifacts`; S3-compatible object storage is not implemented yet. Mount a durable
  volume and back it up with the database.
- PostgreSQL is the canonical database for the upcoming agent-centric runtime
  (concurrent claims, budget reservations, message locking). SQLite remains supported for
  local/dev/single-operator mode; see `docs/agent-centric-design.md`.
- Local Postgres verification harness:
  ```bash
  make postgres-up          # compose.postgres.yml on 127.0.0.1:55432
  uv sync --extra postgres
  make test-postgres        # marked integration tests (alembic head, triggers, locking)
  make postgres-down
  ```

## TLS termination

Terminate TLS at a reverse proxy and keep Broski bound to loopback or a private network.
Example nginx front end:

```nginx
server {
    listen 443 ssl http2;
    server_name broski.example.internal;

    ssl_certificate     /etc/ssl/certs/broski.crt;
    ssl_certificate_key /etc/ssl/private/broski.key;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        # Set by your SSO/auth proxy (see below), never trust client-supplied values.
        proxy_set_header X-Remote-User $remote_user;
    }
}
```

Set `auth.cookie_secure: true` when serving over HTTPS:

```yaml
auth:
  enabled: true
  cookie_name: "broski_api_key"
  cookie_secure: true
  # sso_header: "X-Remote-User"   # optional, see below
```

## Reverse-proxy SSO header

For an SSO/OIDC proxy that authenticates users and forwards an identity header (for
example oauth2-proxy, Authelia, or nginx auth_request):

1. Create matching local users first with `uv run broski --create-user <username> --role ...`
   (the header username must match the local username exactly, case-insensitively).
2. Enable auth and configure the trusted header name:

```yaml
auth:
  enabled: true
  cookie_secure: true
  sso_header: "X-Remote-User"
```

3. Have the reverse proxy set/overwrite the header after authentication. Broski maps an
   active matching local user to their role; unknown or inactive identities receive 401.

Security notes:

- Only enable `sso_header` when the app is unreachable except through the trusted proxy;
  anyone who can send that header directly could impersonate a user. Firewall the app
  port and strip incoming copies of the header at the proxy.
- Broski does not implement OIDC discovery/token validation itself; the proxy must
  validate SSO tokens and forward a trusted identity.
- API keys and login cookies still work when no SSO header is present.
- Use HTTPS end-to-end at the proxy; never expose the API key cookie over plain HTTP.

## Per-project ACLs

With `auth.enabled: true`:

- Global `admin` users can access and manage all projects.
- Global `operator`/`viewer` users only see projects where they are members
  (`project_members`). The project creator is automatically added as `operator`.
- Project member roles: `operator` (project read/write) and `viewer` (project read-only).
- Project operators/admins manage members via the project **Members** UI section or
  `/api/projects/{id}/members` (`GET`/`POST`), `PATCH/DELETE
  /api/projects/{id}/members/{member_id}`.
- Unauthenticated or non-member project requests return `403 project_forbidden` for API
  clients and 403 HTML for browser routes; list/audit/approval endpoints filter to
  accessible projects.

## Agent-centric runtime operations and migrations

Agent-centric campaigns are opt-in. Campaign creation/controls are under
`/api/projects/{id}/agent-campaigns` and the `/campaigns` UI; deterministic workflow
plans/presets remain the default. PostgreSQL is the canonical runtime DB for concurrent
agent claims/reservations/messages.

Agent-runtime migrations (apply with `uv run alembic upgrade head`):
- `agent_runtime_001` — campaigns, sessions, actions, budget grants/reservations/ledger,
  entity links, plan task session link.
- `agent_tool_integration_001` — action tool job/approval links.
- `agent_messages_001` — agent message bus + versioned blackboard.
- `agent_goal_controls_001` — pause request + success-criteria review acknowledgement.

Rollback: back up the database and `data/artifacts` first, then run
`uv run alembic downgrade agent_messages_001` (or `-1` one step at a time). Downgrades drop
agent tables/columns and are destructive; use a maintenance window. Verify with
`uv run alembic current` / `uv run alembic upgrade head`. Run `make postgres-up` and
`make test-postgres` to validate migrations/triggers/claims on PostgreSQL 18.

Operator controls: pause/cancel/resume/acknowledge-review on campaigns and sessions;
pending tool approvals are decided through the existing Jobs & approvals API/UI. Pausing
a running agent takes effect between turns; resuming preserves campaign state and budget
ledger; scope/authorization revocation stops goal campaigns when the revocation gate is
enabled.

## Still not implemented

- External queue broker (DB-backed worker remains).
- S3/object storage abstraction (local `data/artifacts` remains).
- Native OIDC/OAuth client flow (reverse-proxy SSO header is supported).
- Automated live validation for tools not installed in this environment
  (`katana`, `naabu`, `subfinder`, ProjectDiscovery `httpx`).
