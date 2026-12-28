# Broski AI

Autonomous authorized penetration testing platform for security professionals.

- Product intent: [intent.md](intent.md)
- Implementation plan: [plan.md](plan.md)
- Provider swap and cost controls: [docs/provider-swap.md](docs/provider-swap.md)
- Future multi-user path: [docs/future-multi-user.md](docs/future-multi-user.md)
- Acceptance results: [docs/acceptance.md](docs/acceptance.md)

Status: Phase 5 complete (v1 hardening: security regression suite, resource limits,
DB-level audit triggers, LLM budgets, config endpoint, packaging docs, lab compose) with
an offensive-security themed dashboard UI (dark console theme, mission stats, status
badges, quick section navigation), a bounded recon loop (policy-gated iterative
reconnaissance with optional LLM candidate selection and approval pauses), and persistent
loop runtime (LoopRun/LoopStep history, approval resume, background worker execution,
cancellation).

## Setup

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --extra dev
```

Optionally copy `.env.example` as a reference for environment variables (the app does
not load `.env` automatically; export variables in your shell).

## Run

Single command after setup:

```bash
make run             # or: uv run broski
# web UI: http://127.0.0.1:8000/
# API docs: http://127.0.0.1:8000/docs
# health:  http://127.0.0.1:8000/healthz
```

Optional safe local lab target for integration testing (loopback only):

```bash
make lab-up          # docker compose -f compose.lab.yml up -d -> http://127.0.0.1:8080
make lab-down
```

Run all checks with one command: `make check` (ruff, mypy, pytest).

The server binds to `127.0.0.1` by default. An inline job worker thread starts with the
app when `worker.inline` is true (default). To run a standalone worker process, set
`worker.inline: false` in `config/local.yaml` and run:

```bash
uv run broski --worker
```

Runtime data (SQLite database and artifacts) lives under `data/` and is gitignored. The
app initializes its schema on startup; Alembic migrations are available for managed
schema changes:

```bash
uv run alembic upgrade head
```

## Phase 1 scope

- Create/update/delete assessment projects; deletion requires explicit confirmation.
- Maintain a structured authorization record (authorizer, approval reference, validity
  window, authorized targets, allowed methods); replacing it requires confirmation.
- Upload an optional authorization document; stored with SHA-256 hash recorded in audit.
- Manage allow/exclude scope rules with ports, protocols, methods, and rate/concurrency
  limits; mutations require confirmation and are validated.
- Deterministic policy engine enforces authorization window, authorized targets, scope
  rules, tool risk tiers, prohibited methods, budgets, DNS rebinding/exclusion checks,
  metadata denial, loopback/link-local explicit scoping, and redirect escape checks.
- Append-only audit log of all project, authorization, and scope changes; actor is
  taken from `X-Actor-Id` (defaults to `local-operator`) as a future auth seam.

Policy checks are exposed at `POST /api/projects/{id}/policy/evaluate`; method catalog
at `GET /api/methods`; audit at `GET /api/projects/{id}/audit` and `GET /api/audit`.

## Phase 2 scope

- SQLite-backed job queue with `Job`, `ApprovalRequest`, `Evidence`, `Asset`, and `Service`
  tables; separate Alembic migration included.
- Tool gateway submits jobs only after policy evaluation; denials and rejected parameters
  are audited and no job is created.
- Worker supports an inline thread or standalone `broski --worker` process. Before
  execution it re-runs the policy check (fresh scope/authorization/DNS resolution) and
  requires an approved approval request for approval-gated methods.
- Live adapters: `dns_lookup`, `http_get`, `tls_check` (tier 1 auto), `nmap`, `dir_enum`
  (tier 2 auto with scope limits), and `vuln_scan` (tier 3, human approval required,
  built-in allowlisted read-only templates only). No arbitrary command runner exists.
- HTTP adapter connects to the policy-resolved IP with correct Host/SNI (DNS rebinding
  mitigation); redirects are re-checked by policy and out-of-scope redirects are blocked
  and recorded instead of followed.
- Per-job workspace, fixed argv execution for nmap, timeouts, output caps, rate-limit
  sleep for directory discovery, and raw output captured as SHA-256-hashed evidence files.
- Assets and services are upserted from adapter observations; job result summaries and
  audit events link to evidence IDs and hashes.

Job/approval/inventory API:
- `POST /api/projects/{id}/jobs` (submit a tool job; returns 202)
- `GET /api/projects/{id}/jobs`, `GET /api/jobs/{job_id}`
- `GET /api/approvals?project_id=&status=`
- `POST /api/approvals/{id}/approve`, `POST /api/approvals/{id}/deny`
- `GET /api/projects/{id}/assets`, `/services`, `/evidence`

## Phase 3 scope

- CSV and JSON report ingestion via `POST /api/projects/{id}/ingest` (multipart field
  `file`): field alias normalization, required title/description derivation, CVSS/CVE/CWE
  normalization, severity derivation, asset upsert, raw report + per-record proof
  evidence hashed with SHA-256.
- Deterministic dedupe fingerprint per project; duplicate records merge evidence/CVE refs,
  increment `dedupe_count`, keep the higher severity/CVSS, and record conflicts in
  `details.conflicts`.
- Agent orchestration pipeline (started by ingest and re-runnable with
  `POST /api/projects/{id}/analyze`):
  - `recon` — inventory relationships and missing information.
  - `vuln_analyst` — deterministic CVE/CWE/CVSS interpretation + optional LLM summary.
  - `evidence_validator` — marks findings `supported`, `needs_review`, or `unverified`
    from evidence presence, rejected evidence, and duplicate conflicts; preserves human
    review decisions.
  - `risk_analyst` — deterministic weighted risk score/priority (severity,
    exploitability, asset criticality, business impact, exposure, evidence quality) plus
    optional LLM rationale that never overrides computed score/priority.
  - Every run stored in `agent_runs` with status, input/output summary, provider/model,
    token usage, timing, and error; audit event `analysis.completed` recorded.
- Human verification endpoints:
  - `POST /api/findings/{id}/validation` (`unverified`, `supported`, `needs_review`,
    `verified`, `rejected`)
  - `POST /api/evidence/{id}/validation` (`unvalidated`, `supported`, `contradictory`,
    `verified`, `rejected`)
  - Human validation status is preserved on later analysis reruns.
- Finding/risk/agent APIs: `GET /api/projects/{id}/findings`, `GET /api/findings/{id}`,
  `GET /api/projects/{id}/risk-assessments`, `GET /api/projects/{id}/agent-runs`.
- LLM layer works when a provider/key is available; if unavailable, analysis completes
  deterministically and records `partial` status with `llm_errors` instead of failing.

## Phase 4 scope

- Expanded dashboard (`/projects/{id}`): offensive-security console theme with mission
  stats, badge system, quick anchor navigation, assets & services, report ingestion
  upload, live job submission, jobs and approvals tables with approve/deny forms,
  findings with validation review forms, evidence with validation forms, risk priority
  overview, reports list/generation, and audit log. Existing authorization/scope
  management UI is preserved. Static theme CSS lives at `src/broski/web/static/app.css`
  and is served at `/static/app.css`.
- Report model (`reports`) storing type, title, `draft`/`approved`/`published` status,
  Markdown content, structured snapshot data, flagged finding IDs, generator/approver/
  publisher metadata, timestamps.
- Five report types generated deterministically from stored evidence/findings/risk:
  `technical`, `executive`, `attack_surface`, `risk`, `remediation` (with CWE-based
  remediation guidance). Reports include authorization/scope summary, findings,
  evidence hashes, risk component breakdown/rationales, and an explicit warning section
  for `unverified`/`needs_review` findings.
- Human workflow: `approve` requires `confirm=true`; `publish` requires `confirm=true`,
  a previously approved report, and `acknowledge_unverified=true` if any flagged findings
  exist (recomputed at publish time). State transitions and decisions are audited
  (`report.generated`, `report.approved`, `report.published`).
- Report viewing/download/export: dashboard page `/reports/{id}` with approve/publish
  forms, Markdown download `/reports/{id}/download`, and API export
  `GET /api/reports/{id}/export?format=markdown|html` (safe Markdown-to-HTML renderer).
- Report API: `POST /api/projects/{id}/reports`, `GET /api/projects/{id}/reports`,
  `GET /api/reports/{id}`, `POST /api/reports/{id}/approve`,
  `POST /api/reports/{id}/publish`.

## Phase 5 scope

- Security regression suite: consolidated scope-bypass denial/audit matrix (auth cap,
  exclusion, port/protocol/method, prohibited method, metadata, loopback), DNS rebinding
  between submission and execution, scope rule expansion beyond authorization blocked,
  static assertion no prohibited/arbitrary-command adapters exist; runner verified to not
  interpret shell metacharacters.
- Resource limits: runner timeout + output truncation, missing executable failure, report
  ingestion max size, authorization document max size, project step budget on job
  submission, LLM per-analysis call/token budgets, markdown renderer escapes raw HTML.
- Audit integrity: ORM-level append-only guard plus SQLite `BEFORE UPDATE`/`DELETE`
  triggers (applied on startup and via migration `0be8b246f866_audit_triggers.py`) so
  bulk SQL cannot modify or remove audit rows.
- LLM cost controls: `llm.max_calls_per_analysis` (default 8),
  `llm.max_total_tokens_per_analysis` (default 20000); budget exhaustion yields partial
  agent runs with deterministic findings/risk still produced; calls/tokens recorded in
  analysis summaries and `agent_runs`.
- Config introspection: `GET /api/config/llm` exposes provider/model/budget settings and
  `api_key_present` only (never key values).
- Packaging/docs: `Makefile` single-command targets, `compose.lab.yml` safe loopback lab,
  provider swap docs, future multi-user path docs, acceptance results mapping.

## Bounded recon loop

`POST /api/projects/{id}/loops/recon` (body `{"max_iterations": 3}`, 1-10) and the
dashboard form **Run recon loop** run a bounded planner/observe/act loop:

- Candidates are derived deterministically from authorized targets, existing assets/
  services, and scope allow rules (explicit IP/domain targets and restricted ports);
  actions already present in project jobs are suppressed.
- Optional LLM planner may only select an index from the precomputed candidate list;
  provider/budget failures fall back deterministically and are recorded.
- Every action runs through the tool gateway (policy + budget + approval + evidence +
  audit) with synchronous execution by the loop; approval-gated methods create a
  `pending_approval` job and pause the loop with `status=awaiting_approval` (never
  auto-approved).
- Bounded by `max_iterations`, project job budgets, LLM budgets, and stop reasons:
  `no_candidates`, `approval_required`, `budget_exhausted`, `max_iterations`,
  `all_candidates_denied`, `missing_authorization`, `loop_error`.
- Traced with audit events (`recon_loop.started`, `recon_loop.step`,
  `recon_loop.completed`) and a `recon_loop` `AgentRun` containing all step summaries,
  selected candidates, outcomes, and LLM usage.

### Persistent loop runtime (Phase 6)

- `LoopRun` / `LoopStep` tables persist loop state and full step history; each API/UI loop
  run returns `loop_run_id`, and old runs remain queryable.
- Paused approval steps keep a `pending_job_id`; approving the linked job queues the loop
  for worker auto-resume (`recon_loop.queued`), denying blocks the loop
  (`stop_reason=approval_denied`). `POST /api/loops/{id}/resume` or the loop detail
  **Resume loop** button settles the approved job and continues iterations.
- Background scheduling: `POST /api/projects/{id}/loops/recon` with
  `{"background": true}` (or dashboard checkbox) creates a queued `LoopRun`; the worker
  claims queued loop runs first, then queued jobs, using the configured LLM provider with
  deterministic fallback.
- Cancellation: `POST /api/loops/{id}/cancel` / **Cancel loop** cancels pending jobs,
  denies pending approvals, marks awaiting steps `cancelled`, and audits
  `recon_loop.cancelled`.
- History UI: project dashboard **Loop runs** table and `/loops/{id}` detail page with
  steps, status/stop reason, LLM usage, pending job, resume/cancel controls.
- Loop API: `GET /api/projects/{id}/loops`, `GET /api/loops/{id}`,
  `POST /api/loops/{id}/resume`, `POST /api/loops/{id}/cancel`.

## Configuration

Defaults live in `config/default.yaml`. Create `config/local.yaml` (gitignored) for local
overrides, or use environment variables with the `BROSKI_` prefix and `__` nesting, for
example `BROSKI_APP__PORT=9000` or `BROSKI_LLM__PROVIDER=claude`.

LLM provider defaults to DeepSeek (`deepseek-chat` via OpenAI-compatible API with
`DEEPSEEK_API_KEY`). Configure `llm.provider` as `deepseek`, `litellm` (OpenAI-compatible
gateway), `claude`/`anthropic` (optional `anthropic` extra), `codex`, or `opencode`
(CLI bridges; configure `llm.command` for custom command lines). Missing credentials or
provider errors trigger deterministic fallback with recorded agent errors.
Cost controls: `llm.max_tokens`, `llm.max_calls_per_analysis`,
`llm.max_total_tokens_per_analysis`, `llm.timeout_seconds`. See
[docs/provider-swap.md](docs/provider-swap.md) for provider swap examples and
`GET /api/config/llm` for effective non-secret configuration.

## Development checks

```bash
uv run pytest
uv run ruff check .
uv run mypy
```
