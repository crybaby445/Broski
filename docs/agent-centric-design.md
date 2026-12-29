# Agent-Centric Architecture — Phase 0 Contracts & Design

Status: **Phase 0–8 implemented** (contracts, Postgres verification harness, bounded
agent runtime core, capability/tool layer via the gateway, message bus/blackboard +
delegation/await coordination, the Minimal Supervisor M1 vertical slice,
capability-backed specialist definitions + deterministic workflow presets, full opt-in
goal-driven supervisor campaigns with operator controls, campaign/session observability
with trace UI/graph, and hardening/docs/rollout with the knowledge-graph gate). Existing
workflow paths remain the default; agent-centric execution is opt-in through the
`agent_loop` plan task, campaign APIs/UI, and runtime services. The revised implementation
plan remains `tmp/agent-centric-implementation-plan.md`.

## 1. Rollout and defaults

- Agent-centric mode is **opt-in**. Existing workflow plans, recon loops, analysis,
  research/validation/exploitation suites, presets, and APIs remain the default and the
  deterministic fallback.
- Phase 1 introduces the `agent_loop` task type and agent runtime tables; no existing plan
  task types change.
- Agent-oriented control flow is added only through new agent/campaign entry points.
- Existing deterministic linear workflows are retained as **workflow presets** that invoke
  the same capability services.

## 2. Action protocol (one validated action per turn)

Contracts live in `src/broski/agents/contracts.py` and are covered by
`tests/test_agent_contracts.py`. The runtime accepts one validated action per agent turn.
Provider-agnostic baseline: the model returns JSON (fenced JSON allowed) parsed with
`extract_json()` and validated with `parse_agent_action()`. Invalid actions consume an
attempt, are recorded, and never execute.

| Action | Required fields | Purpose / boundary |
|---|---|---|
| `request_tool` | `capability_id`, `method`, `target` (optional `port`, `protocol`, `parameters`, `rationale`) | Only path to tool execution; validated against capability permissions, then routed through the existing gateway. |
| `send_message` | recipient (`to_session_id`, `to_agent_id`, or `topic`), `kind`, `payload` | Explicit agent-to-agent communication; optional `correlation_id`. |
| `update_blackboard` | `namespace`, `key`, `value`, optional `expected_version` | Shared versioned state entry outside the structured campaign doc. |
| `update_campaign_state` | `updates` (non-empty, mutable keys only), optional `expected_version` | Supervisor-safe campaign state mutation. Mutable keys: `hypotheses`, `gaps`, `completed_capabilities`, `in_flight`, `evidence_ids`, `decisions`. Objective, success criteria, constraints, stop criteria, and budget usage are not supervisor-writable. |
| `delegate` | `target_agent_id`, `goal` (optional `context`, `budget_grant`, `success_criteria`, `correlation_id`) | Spawn a bounded child session. Runtime enforces child count/depth/budget caps; a grant cannot exceed parent/campaign remaining. |
| `await_result` | `target_session_id` or `correlation_id` (optional `timeout_seconds`) | Suspend until child/message result arrives. |
| `ask_human` | `question` (optional `context`, `options`, `blocking`) | Suspend for operator decision/review. |
| `finish` | `outcome` (`completed`/`terminated`/`blocked`), `reason`, `summary`, optional `result` | Explicit terminal outcome; `completed` requires `objective_satisfied`. |

### Supervisor boundary (structural)

`SUPERVISOR_ACTION_SET` is exactly:
`delegate`, `await_result`, `update_campaign_state`, `ask_human`, `finish`.
The supervisor definition has **no** `request_tool` capability and no direct tool methods;
enforcement is by capability/action permission checks, not prompt text.

### Outcome and suspension model

- `completed` — objective satisfied (runtime validates success criteria before accepting).
- `terminated` — reasons: `insufficient_evidence`, `no_progress`, `budget_exhausted`,
  `scope_revoked`, `authorization_revoked`, `child_limit_exceeded`,
  `delegation_depth_exceeded`, `deadline_exceeded`, `turn_limit_exceeded`,
  `tool_call_limit_exceeded`, `approval_denied`, `execution_error`.
- `blocked` — cannot proceed safely under current state; partial artifacts preserved.
- `cancelled` — operator cancellation.
- `failed` — runtime/tool error.
- Suspensions (not terminal): `waiting_approval` (`approval_required`),
  `waiting_human` (`needs_human`), `waiting_child`, `waiting_message`.
- Partial results/evidence are preserved for every outcome.

## 3. Capabilities, not a mandatory pipeline

Seven capability domains: `recon`, `analysis`, `research`, `validation`, `exploitation`,
`evidence`, `reporting`.

- **Evidence capture/provenance** is an automatic platform invariant on every tool
  execution (cross-cutting). **Evidence review/QA** is a cross-cutting capability available
  at any point, not a post-exploitation phase.
- `CapabilityManifest` fields: `id`, `domain`, `description`, `execution_class`
  (`passive`/`active`), `risk_tier` (0–5), `approval_policy`
  (`none`/`gateway_per_action`/`exploitation_request_gate`), `inputs`, `outputs`,
  `preconditions`, `tool_methods`, `agent_definition_ids`, `produces_evidence`,
  `evidence_kinds`, `progress_signals`.
- Preconditions encode hard gates (e.g., exploitation requires a confirmed validation
  record; active tools require authorization/scope/approval). Non-linear capability
  selection never bypasses these gates.
- Existing linear plans are workflow presets over the same capabilities and remain the
  deterministic fallback.

## 4. Messages, handoffs, and campaign state

- `AgentMessage`: campaign/session ids, recipient (`to_session_id`/`to_agent_id`/`topic`),
  `kind` (`delegate`/`result`/`handoff`/`question`/`answer`/`status`), payload, correlation
  and parent-message ids.
- Typed handoff payloads (`HandoffEnvelope` + `parse_handoff_payload()`):
  - `recon_summary` — counts, asset/service/evidence ids, gap codes, summary
  - `research_items` — item count/ids, CVE refs, gap codes, summary
  - `validation_verdicts` — record ids, confirmed/refuted/inconclusive/needs-review ids,
    verdict counts, summary
  - `exploitation_candidates` — request ids, pending/approved/completed counts, summary
  - `report_input` — report id/type/status, flagged finding ids, summary
  - `evidence_summary` — evidence ids, entity-link count, summary
- `CampaignState`: `campaign_id`, `objective`, `success_criteria`, `constraints`,
  `stop_criteria`, `hypotheses`, `gaps`, `completed_capabilities`, `in_flight`,
  `evidence_ids`, `decisions`, `budget_usage`. Objective/success criteria/constraints/stop
  criteria are operator-owned; `budget_usage` is runtime-owned; supervisor mutates only the
  allowed keys above through `update_campaign_state`.

## 5. Budget and termination model

`AgentBudgetLimits` dimensions: `max_turns`, `max_tool_calls`, `max_tokens`,
`max_cost_micros`, `max_runtime_seconds`, `max_child_agents`, `max_delegation_depth`,
`max_concurrent_tasks`. `BudgetUsage` tracks `turns`, `tool_calls`, `tokens`,
`cost_micros`, `runtime_seconds`, `child_agents`.

- Campaign limits are fixed at campaign creation (operator changes only, audited).
- Supervisor allocates child grants within remaining capacity; cannot mint/raise budget.
- Reservations are taken before LLM calls/tool requests/delegations with an append-only
  usage ledger rolled up to ancestors; unused reservations are released.
- Effective limit = min(agent grant, parent/campaign remaining, project restrictions,
  gateway/system limits, existing job/step/rate limits).
- Runtime (not LLM) evaluates all deterministic termination conditions. LLM may propose
  `objective_satisfied`/`insufficient_evidence`, validated against success criteria/state.

### No-progress detection (runtime-owned)

Progress is state/evidence delta, defined per capability via manifest `progress_signals`
(examples):
- recon: new assets/services/endpoints/coverage/leads or changed service metadata
- research: new items, changed evidence links, new CVE/precondition relevance
- validation: new/changed verdict, evidence, or precondition check
- analysis: new risk assessment or enrichment
- reporting: report created/finalized
- evidence: new evidence/entity links or resolved evidence gaps

Fingerprints:
- **Action**: canonical capability + method + target/port + normalized parameters;
  identical duplicate requests are blocked before execution.
- **Observation/state**: hash of compact result + evidence ids + affected entity ids +
  state delta.
- **Hypothesis**: normalized title/claims/CVE refs; repeats without new evidence count as
  stagnation.

Rules: configurable consecutive no-progress threshold K; ignore pure waits/polling,
in-flight jobs, and one transient-error retry; same tool on a new target or second recon
with new assets is progress. On threshold: pause (`needs_human`) or terminate
`no_progress` per campaign policy; record progress events/audit and expose the streak.

## 6. Graph-ready provenance (ontology v0)

- `EntityRef` (`entity_type`, `entity_id`, canonical key `type:id`) with types: asset,
  service, evidence, finding, recon_endpoint, recon_coverage, recon_lead, research_item,
  validation_record, exploitation_request, report, job, campaign, session, action, message,
  capability.
- `EntityLink`: `from_ref`, `relation`, `to_ref`, `source_session_id`, `evidence_ids`,
  `confidence`, `details`, `created_at`.
- Relation types v0: `has_service`, `has_endpoint`, `has_evidence`, `supports`,
  `contradicts`, `validates`, `confirmed_by`, `exploits`, `derived_from`, `references`,
  `related_to`, `targets`, `produced_by`, `delegated_to`, `reports_on`, `member_of`.
- The agent/campaign coordination graph is derived from sessions, messages, actions,
  capability runs, and `entity_links` via SQL joins/recursive CTEs — no graph database now.
- Full security knowledge graph and graph-backed agent queries are deferred to a post-M1
  gated milestone (read-only, scope-filtered, audited).

## 7. Provider tool-calling spike

Current provider interface (`src/broski/agents/providers/base.py`):
`chat(messages, *, system, max_tokens) -> LLMResponse(text, provider, model, usage)`.
All providers are text-only today:
- OpenAI-compatible: reads `choices[0].message.content` string only; no `tools` payload
  or `tool_calls` parsing.
- Anthropic: concatenates text content blocks; no tools param parsing.
- Bedrock: concatenates `content[].text`; no tool-use blocks.
- CLI bridge: passes prompt on stdin and returns stdout.

Decision for the agent runtime:
- **Baseline (all providers):** append the action JSON contract + capability catalog to the
  system prompt; parse `response.text` via `extract_json()` + `parse_agent_action()`.
  This works across every provider including CLI bridges without changing provider
  interfaces.
- **Optional native tool-calling adapters later:** extend the provider interface with
  capability/tool schemas and structured `tool_calls`, implementing OpenAI-compatible and
  Anthropic/Bedrock mappings first; CLI bridges keep the JSON protocol. Missing/invalid
  provider responses fall back deterministically and consume budget/attempts.
- Native tool calling does not expand safety boundaries: all tool requests still validate
  and execute through the gateway.

## 8. PostgreSQL canonical runtime DB and SQLite limits

- **PostgreSQL is the canonical runtime DB** for agent-centric phases. Claiming, leases,
  budget reservations, and message/idempotency locking are designed against PostgreSQL
  (`SELECT ... FOR UPDATE SKIP LOCKED`, transactional reservations, JSONB, recursive CTEs).
- **SQLite** remains supported for local/dev/single-operator mode and the fast test suite,
  with documented limits: single-writer locking (busy errors under concurrency), no
  row-level locks/`SKIP LOCKED`, and no runtime-correctness guarantees for concurrent
  workers/agents. Do not design runtime correctness around SQLite behavior.

### Test harness

- `compose.postgres.yml` provides a local PostgreSQL 18 test service on `127.0.0.1:55432`.
- `make postgres-up` / `make postgres-down` manage it; `make test-postgres` runs the marked
  integration suite against it.
- `tests/test_postgres_integration.py` is marked `postgres`, skipped unless
  `BROSKI_TEST_POSTGRES_URL` is set (never part of the default SQLite suite). Each test uses
  an isolated schema; coverage includes Alembic upgrade head, PostgreSQL audit trigger
  enforcement, connectivity/session behavior, and row-lock/`SKIP LOCKED` primitives.
- SQLite stays the default `uv run pytest` path; CI/local verification for agent runtime
  phases must include the Postgres suite.

## 9. Phase 0 verification (at Phase 0 completion)

Verified on 2026-12-28:

```bash
uv run pytest                       # 208 passed, 3 postgres tests skipped
uv run ruff check .                 # clean
uv run mypy                         # clean, 99 source files
# fresh SQLite upgrade -> exploitation_execution_001 (head)
BROSKI_TEST_POSTGRES_URL=... uv run pytest -m postgres   # 3 passed
```

Live PostgreSQL 18 verification (postgres integration suite) covered:
- Alembic upgrade head against a fresh database, including Postgres audit trigger from
  `postgres_audit_001` and database-level update/delete blocking.
- `init_db()` trigger install + application engine/session connectivity.
- `SELECT ... FOR UPDATE SKIP LOCKED` row-lock primitives for later claim/reservation work.

Live migration verification caught a pre-existing PostgreSQL incompatibility in migration
`533db31f892f_plan_evidence_review_gate.py` (boolean server defaults `sa.text('1')`/`'0'`);
fixed to `sa.true()`/`sa.false()` so fresh upgrades pass on both SQLite and PostgreSQL.
No new production tables or runtime behavior were added in Phase 0 beyond contracts and
the test harness.

## 10. Phase 1 implemented — agent runtime core

### Data model and migration

- Migration `agent_runtime_001_agent_runtime_core.py` adds:
  - `agent_campaigns` (objective, success criteria, constraints, stop criteria, status/
    outcome, state + version, no-progress policy, deadline, creator/timestamps)
  - `agent_sessions` (campaign/project/parent links, definition id, goal, status/outcome/
    suspension reason, turn/action/streak counters, last decision/result summary, provider/
    usage counters, lease owner/expiry/heartbeat, cancel flag, timestamps)
  - `agent_actions` (turn, action type/status, request, action fingerprint, result,
    progress delta, error, timestamps)
  - `agent_budget_grants` (campaign/session/parent grants + limit columns)
  - `agent_budget_reservations` (active/consumed/released reservations)
  - `agent_usage_events` (append-only usage ledger: campaign/session/grant/reservation,
    dimension, amount, reason)
  - `entity_links` (graph-ready typed provenance skeleton)
  - `plan_tasks.agent_session_id` link column
- All existing task types and workflow APIs are unchanged.

### Services and runtime

- `domain/agent_campaigns.py`: campaign/session creation and snapshots, claim/lease
  (`claim_next_agent_session`, `claim_agent_session`, `heartbeat_agent_session`,
  `recover_expired_agent_sessions`), cancel, mutable campaign-state updates, finalize/
  suspend with audit events.
- `domain/agent_budgets.py`: hierarchical grants, strict parent-child limit validation,
  transactional reservations, consume/release, usage ledger, rollups, effective limits,
  default limits from settings.
- `domain/entity_links.py`: create/list provenance links.
- `agents/runtime.py`: bounded action loop using the Phase 0 contracts:
  - validates LLM output into exactly one action; invalid actions consume a turn/budget
    and are recorded;
  - enforces allowed actions and allowed capabilities from the agent definition;
  - reserves/consumes leading ledger budget for turns, tool calls, and tokens; release on
    failure; rejects duplicate action fingerprints before execution;
  - deterministic termination evaluator: operator cancellation, precondition hook
    (authorization/scope revocation), campaign/session deadline, turn/tool/token budget
    reasons, no-progress policy, provider/budget failure, handler failure;
  - no-progress fingerprints: canonical action fingerprint, project/state progress
    signature (entities + campaign hypotheses/gaps/capabilities/evidence, excluding
    decisions/budget noise), duplicate hypothesis handling, streak threshold with
    `terminate` or `pause` policy;
  - deterministic fallback without provider (blocked / insufficient_evidence) and clean
    failure on provider/handler errors;
  - human suspension (`ask_human`), resume (`resume_agent_session` resets streak and
    continues), action/budget audit events;
  - injectable action handler map for Phase 2 tool wiring (`ActionHandlerContext` /
    `ActionHandlerResult`); request_tool requires explicit allowed capability + handler.
- `agents/registry.py`: built-in `bounded_agent` and coordination-only `supervisor`
  definitions; new opt-in `agent_loop` plan task with parameter validation.
- `agents/master.py`: `agent_loop` plan-task dispatch, `agent_session_id` linkage, and
  plan-level `awaiting_approval` settle/resume for agent sessions awaiting human input.
- `TaskResult` / `PlanTask` snapshots expose `agent_session_id`.

### PostgreSQL verification (Phase 1)

- Claim path uses `SELECT ... FOR UPDATE SKIP LOCKED` on PostgreSQL; budget reservations
  lock the grant chain with `SELECT ... FOR UPDATE`. SQLite uses its documented
  single-writer/dev fallback (no row-lock semantics).
- New live Postgres integration tests verify concurrent claims return different sessions
  without blocking, reservation row-lock serialization prevents budget overcommit, and
  migration `agent_runtime_001` creates all new tables/column.

### Verification at Phase 1 completion

```bash
uv run pytest                         # 228 passed, 5 postgres tests skipped
uv run ruff check .                   # clean
uv run mypy                           # clean, 103 source files
# fresh SQLite upgrade -> agent_runtime_001 (head) and downgrade verified
BROSKI_TEST_POSTGRES_URL=... uv run pytest -m postgres   # 5 passed
```

## 11. Phase 2 implemented — capability and tool layer via gateway

### Capability catalog (`domain/capabilities.py`)

- All seven domains are represented:
  - passive non-tool manifests: `analysis_findings`, `research_intelligence`,
    `validation_evidence`, `evidence_review` (cross-cutting evidence review/QA;
    capture/provenance remains a gateway invariant), `reporting_draft`;
  - tool-backed manifests derived from `TOOL_SPECS` + registered adapters:
    `recon_passive`, `recon_active`, `recon_consequential`, `exploitation_poc`.
- Tool manifests derive tool methods, risk tier, approval policy, execution class, and
  evidence contract from gateway/policy metadata:
  - `recon_passive` (tier 1, passive, no approval),
  - `recon_active` (tier 2, active, no approval),
  - `recon_consequential` (tier 3, active, `gateway_per_action`),
  - `exploitation_poc` (tier 3, active, `exploitation_request_gate`,
    `confirmed_validation_record` precondition).
- `resolve_tool_capability(capability_id, method)` validates unknown capability,
  method membership, unknown/unimplemented method, adapter availability, and risk-tier
  consistency.
- API: `GET /api/agent-capabilities` returns the structured catalog.
- Built-in `bounded_agent` now allows `recon_passive`; `supervisor` remains coordination
  only with no capabilities.

### Gateway-backed `request_tool` handler (`agents/tool_handlers.py`, `agents/handlers.py`)

- Runtime action handlers moved to `agents/handlers.py`
  (`ActionHandlerContext`, `ActionHandlerResult`, `HANDLER_STATUSES`) and re-exported
  from runtime.
- Default `RequestToolAction` handler:
  1. resolves capability/method and denies + audits invalid capability/method/tier
     requests (`agent.tool_denied`);
  2. submits through `gateway.submit_tool_job(..., execute_sync=True)` as the only
     execution path; policy/budget/adapter/exploit gates stay unchanged;
  3. on `pending_approval`: returns `awaiting_approval`, storing the job and approval on
     the action; runtime suspends the session as `waiting_approval`
     (`approval_required`) with an `await_approval` decision and audit;
  4. on success: returns a compact sanitized observation (job/method/target/status,
     evidence id/kind/filename/sha256, asset/service/finding/endpoint ids, recon
     endpoint/coverage/lead counts, sanitized summary with body/headers trimmed) and
     audits `agent.tool_completed`;
  5. on failure/denial: maps job status to failed/denied with audit
     (`agent.tool_failed` / `agent.tool_denied`).
- Migration `agent_tool_integration_001` adds `agent_actions.tool_job_id` and
  `agent_actions.approval_request_id` links.

### Approval pause/resume and scope drift

- `resume_agent_session` settles a suspended `request_tool` action before continuing:
  - pending approval -> raises 409 `approval_pending` (session stays `waiting_approval`);
  - denied approval -> action becomes `denied` with reason, progress/no-progress
    accounting continues;
  - approved -> capability/definition revalidated, deadline/budget check enforced before
    execution, then queued job is claimed and executed via `gateway.execute_job`
    (fresh policy/scope/authorization/DNS recheck + exploit gates). Scope/authorization
    removal between approval and resume denies the job (`job.policy_recheck_denied`) and
    marks the action denied; no evidence is produced.
  - successful job -> action updated with compact observation and progress delta, audit
    `agent.tool_completed`, then runtime continues to the next turn.
- Plan-level `agent_loop` tasks pause on approval via the existing plan status and resume
  through `POST /api/plans/{id}/resume` (blocked with `approval_pending` until approved).
- Trailing progress reset on resume only happens for human suspensions
  (`waiting_human`); approval settlements preserve no-progress accounting.

### Verification at Phase 2 completion

```bash
uv run pytest                         # 237 passed, 5 postgres tests skipped
uv run ruff check .                   # clean
uv run mypy                           # clean, 106 source files
# fresh SQLite upgrade -> agent_tool_integration_001 (head) verified
BROSKI_TEST_POSTGRES_URL=... uv run pytest -m postgres   # 5 passed
```

## 12. Phase 3 implemented — message bus, blackboard, delegation, and await/wake

### Data model and migration

- Migration `agent_messages_001_agent_messages_blackboard.py` adds:
  - `agent_messages`: campaign/project/from/to session or agent/topic, kind
    (`delegate`/`result`/`handoff`/`question`/`answer`/`status`), payload JSON,
    correlation/parent-message ids, optional `idempotency_key` unique per campaign,
    status (`pending`/`delivered`/`processed`/`failed`/`cancelled`),
    delivered/processed/updated timestamps, error.
  - `agent_blackboard`: campaign-scoped versioned key/value entries
    (`namespace`, `key`, JSON `value`, `version`, `updated_by_session_id`) with unique
    `(campaign_id, namespace, key)`.

### Services

- `domain/agent_messages.py`:
  - `send_message()` with contract validation (recipient required, typed handoff payload
    validation for `kind=handoff`), same-campaign session validation, idempotency by
    `(campaign_id, idempotency_key)`, audit `agent.message_sent`, optional wake-up;
  - `send_handoff()` convenience validating all six typed handoff payloads
    (`recon_summary`, `research_items`, `validation_verdicts`,
    `exploitation_candidates`, `report_input`, `evidence_summary`);
  - `claim_pending_messages()` for session/agent/topic inbox claiming with PostgreSQL
    `FOR UPDATE SKIP LOCKED` (SQLite single-writer fallback), pending → delivered,
    audit `agent.message_delivered`;
  - `claim_wait_message()` / `has_matching_wait_message()` for address + target-session/
    correlation matching, marking processed with audit;
  - `complete_messages()` / `complete_message()` processed/failed/cancelled completion;
  - `wake_waiting_sessions()`: matching `waiting_child`/`waiting_message` sessions are
    moved back to `created` (scheduler-claimable), recording `agent.session_woken` and
    `woken_by_message_id`/`woken_at` in `last_decision`.
- `domain/agent_blackboard.py`:
  - `publish_blackboard()` with optimistic concurrency (`expected_version`;
    `blackboard_version_conflict` 409 with current/expected), row lock on PostgreSQL,
    `agent.blackboard_created`/`agent.blackboard_updated` audit;
  - `get_blackboard_entry()` / `list_blackboard_entries()`.

### Runtime coordination actions

- `AgentActionContext` handler types remain in `agents/handlers.py`; runtime now handles
  coordination actions internally when allowed by the agent definition:
  - `update_blackboard`: publish versioned entry; version conflicts become failed action
    outcomes; blackboard state participates in progress signature.
  - `send_message`: send typed/inbox message; unknown target agent or invalid handoff
    becomes failed action; messages are audited and can wake waiting sessions.
  - `delegate`: validates target definition, delegation depth, active concurrent-child
    cap and `child_agents` budget; creates child session with parent link and budget
    grant derived/capped from parent; reserves/consumes child budget; creates a
    `delegate` message (goal/context/success criteria/correlation) for child inbox;
    records child/correlation/message ids in action result. Depth overflow terminates
    `delegation_depth_exceeded`; child cap exhaustion terminates `child_limit_exceeded`;
    max concurrent tasks is a denied action.
  - `await_result`: matches an existing pending/delivered message by target session or
    correlation (marks processed) or suspends as `waiting_child`/`waiting_message` with
    wait criteria persisted in `last_decision`. Resume is blocked with 409
    `await_pending` until a matching message exists.
- Child result delivery: `finalize_agent_session()` automatically sends a `result` message
  to the parent session (matching delegate correlation, idempotent per child), which wakes
  a waiting parent; parent resume settles the suspended `await_result` action, records the
  result, and continues.
- Agent inbox: runtime claims pending messages per turn and includes them in the prompt
  payload (`inbox`); messages are marked processed/failed around the model call. A child
  session sees its delegate goal/context via inbox; an `await_result` can also consume a
  message already delivered to inbox.
- Progress signature now includes blackboard entries, processed message count, and child
  session states/outcomes, so coordination progress is observable without weakening
  no-progress checks.
- `resume_agent_session()` accepts woken `created` sessions with a suspended await action
  (and settles it inside `run_agent_session()` before new turns), while still enforcing
  `await_pending` for waiting sessions with no matching message.

### Verification at Phase 3 completion

```bash
uv run pytest                         # 243 passed, 6 postgres tests skipped
uv run ruff check .                   # clean
uv run mypy                           # clean, 108 source files
# fresh SQLite upgrade -> agent_messages_001 (head) and downgrade verified
BROSKI_TEST_POSTGRES_URL=... uv run pytest -m postgres   # 6 passed
```

New Phase 3 tests (`tests/test_agent_messages.py`, 6 tests) cover send/claim/complete/
idempotency, all typed handoff contracts, blackboard versioning/conflicts/audit, runtime
blackboard + send_message actions, delegation/await/child result/wake/inbox/resume,
child-count and depth terminations, restart persistence, and PostgreSQL concurrent
message claiming.

## 13. Phase 4 implemented — Minimal Supervisor M1 vertical slice

### Passive specialist definitions and read-only execution

- Built-in passive specialist definitions in `agents/registry.py`:
  - `recon_specialist`: capability `recon_analysis` (new passive RECON manifest with no
    tool methods), allowed actions only `send_message`/`finish`, no delegation,
    `max_tool_calls=0`.
  - `research_specialist`: capability `research_intelligence`, allowed actions only
    `send_message`/`finish`, no delegation, `max_tool_calls=0`.
- `agents/specialists.py`: deterministic passive specialist runners
  (`run_specialist_session`) for M1:
  - claims the child session, enforces session turn/token budget (turn limit →
    `turn_limit_exceeded`), runs existing passive recon/research analysis suites
    (no gateway tools), builds typed `recon_summary` / `research_items` handoff payloads
    from snapshots/gaps, records a `specialist_analysis` action and provenance links,
    marks the delegate message processed, and sends a typed handoff message to the parent
    correlated with the delegation. Whitelisted to the two passive specialist definitions.
  - `finalize_agent_session()` now skips the automatic generic `result` message when the
    child already sent a `handoff`/`result` message to its parent, avoiding duplicate
    parent notifications while retaining auto-result for plain scripted children.

### M1 supervisor harness and guardrails

- `agents/minimal_supervisor.py`:
  - `M1_DEFAULT_LIMITS`: `max_turns=10`, `max_tool_calls=0`, `max_tokens=20000`,
    `max_runtime_seconds=600`, `max_child_agents=3` (configurable delegation cap),
    `max_delegation_depth=1`, `max_concurrent_tasks=2`, default no-progress threshold 2.
  - `m1_campaign_constraints()` sets `allowed_delegate_agents` to the two passive
    specialist ids; runtime `delegate` enforces this campaign allowlist structurally.
  - `run_minimal_supervisor()` creates the campaign/supervisor session, runs the bounded
    coordination loop, automatically runs deterministic passive specialists when the
    supervisor suspends waiting for results, resumes on typed handoffs, and stops at
    terminal/suspended/failed states.
- Coordinator actions remain restricted structurally: supervisor actions are exactly
  `SUPERVISOR_ACTION_SET` (no `request_tool`, no capabilities); routing to other agent
  definitions or active workers is denied; no gateway jobs/approvals/evidence/reports are
  produced by the M1 flow.

### Provenance and minimal trace view

- Runtime now writes graph-ready `entity_links`: every action `produced_by` its session;
  delegation `delegated_to` child session; send/await/handoff `references` message;
  specialist action/handoff links included. Entity links are captured in transactions.
- `domain/agent_trace.py` builds a campaign trace (campaign, sessions with actions,
  messages, blackboard, entity links, counts).
- API: `GET /api/projects/{project_id}/agent-campaigns/{campaign_id}/trace` returns the
  minimal read-only demo/audit trace.

### Verification at Phase 4 completion

```bash
uv run pytest                         # 249 passed, 6 postgres tests skipped
uv run ruff check .                   # clean
uv run mypy                           # clean, 111 source files
# fresh SQLite upgrade unchanged at agent_messages_001 (head)
BROSKI_TEST_POSTGRES_URL=... uv run pytest -m postgres   # 6 passed
```

New Phase 4 tests (`tests/test_minimal_supervisor.py`, 6 tests) cover:
state-driven recon → gap evaluation → research delegation → campaign state update →
finish with typed handoffs, provenance/entity links, trace API, and zero
gateway/approval/evidence/report activity; skipping research when recon finds no assets;
structural action/capability/delegation allowlist boundaries; delegation cap and budget
raise attempts; child turn-budget exhaustion reported back to supervisor; no-progress,
turn-limit, and operator cancellation behavior.

## 14. Phase 5 implemented — capability-backed specialists and workflow presets

### Capability execution service (`agents/capability_executor.py`)

- Typed `CapabilityExecutionResult` and deterministic `execute_capability()` for all
  non-tool capability domains, with hard precondition enforcement
  (`capability_precondition_failed` 422 details):
  - `recon_analysis` → existing recon suite, typed `recon_summary`.
  - `research_intelligence` → research suite, typed `research_items`.
  - `validation_evidence` → validation suite, typed `validation_verdicts`.
  - `analysis_findings` → vuln/evidence/risk agents, typed `analysis_summary` (new
    `HandoffKind.ANALYSIS_SUMMARY` / `AnalysisSummaryPayload`).
  - `evidence_review` → cross-cutting evidence QA/link summary,
    `evidence_summary`.
  - `exploitation_sweep` → new `exploitation_sweep` capability manifest
    (domain exploitation, active, risk 3, `exploitation_request_gate`, preconditions
    `authorization_present`, `scope_allow`, `confirmed_validation_record`);
    confirmed-only sweep creates requests (copilot pending / auto unchanged).
  - `reporting_draft` → draft report only, typed `report_input` (never approves or
    publishes).
  - Tool-backed capabilities reject direct execution (`capability_requires_gateway`)
    and remain routed through `request_tool` → gateway/policy/approval gates.

### Capability-backed agent definitions and runner

- Built-in capability-backed definitions in `agents/registry.py`:
  `recon_agent` (recon analysis + passive/active/consequential tool capabilities,
  `request_tool` allowed, gateway/approval gated), `analysis_agent`,
  `research_agent`, `validation_agent`, `evidence_agent`, `exploitation_agent`,
  `reporting_agent`. None can delegate directly; passive domains have no tool actions.
- `agents/capability_agents.py`: deterministic `run_capability_agent_session()`
  validates allowed capability, enforces turn/token budget, executes the capability,
  records a `capability_execution` action, emits typed parent handoff, records
  provenance links, and finalizes.
- `agents/capability_supervisor.py`: supervisor orchestration over capability-backed
  agents (`run_capability_supervisor`), campaign constraint allowlist (children limited
  to configured capability agents/specialists), automatic deterministic child execution,
  state-driven non-linear selection and handoff loop; default limits tuned for
  multi-step capability pipelines.
- Active capability path remains approval-gated: `recon_agent` with provider can request
  `recon_consequential` (`vuln_scan`) → session pauses `waiting_approval`, job
  `pending_approval`, approval pending, no evidence until approval/resume.

### Deterministic workflow presets (`agents/workflow_presets.py`)

- Preset catalog calling the same capability services:
  - `standard_assessment`: recon → optional research → optional validation → optional
    analysis → evidence review → draft report.
  - `recon_research`, `recon_research_recon` (non-linear return to recon),
    `research_repeat` (repeated research), `analysis_report` (legacy fallback shape),
    `recon_report` (skip validation), `exploitation_review` (hard confirmed-validation
    gate).
- `PLAN_TASK_CAPABILITIES` maps existing plan task types to capability ids (except the
  generic `agent_loop`) so legacy DAGs and presets share the same capability layer;
  existing plan DAGs/fallback remain intact.
- `run_workflow_preset()` executes steps in order, skips only optional steps whose
  preconditions are unmet, fails closed on required hard gates, audits
  `workflow.preset_started/completed/failed`, and returns typed per-step results/handoffs.

### Verification at Phase 5 completion

```bash
uv run pytest                         # 253 passed, 6 postgres tests skipped
uv run ruff check .                   # clean
uv run mypy                           # clean, 115 source files
# fresh SQLite upgrade unchanged at agent_messages_001 (head)
BROSKI_TEST_POSTGRES_URL=... uv run pytest -m postgres   # 6 passed
```

New Phase 5 tests (`tests/test_capability_workflows.py`, 4 tests) cover capability
preconditions + confirmed-only exploitation hard gate, workflow preset parity/non-linear
sequences (recon→report, recon→research→recon, repeated research), empty-project optional
skips, capability-backed definitions + active approval gate, and supervisor capability
pipeline + state-driven skip branch.

## 15. Phase 6 implemented — goal-driven campaigns, controls, and safety gates

### Goal campaign service and orchestration

- `agents/capability_supervisor.py`:
  - `create_goal_campaign()` creates campaign/supervisor with capability-agent
    allowlist, optional hierarchical budget override (default
    `CAPABILITY_SUPERVISOR_DEFAULT_LIMITS`: max_turns 30, max_tool_calls 3,
    max_tokens 60000, max_child_agents 10, max_delegation_depth 1,
    max_concurrent_tasks 2), no-progress policy, success criteria, and
    `enforce_revocation_gate=true`.
  - `drive_capability_supervisor_session()` runs or resumes the supervisor lifecycle,
    auto-executing deterministic capability/specialist children, resuming on typed
    handoffs, and stopping at terminal/suspended states.
  - `run_capability_supervisor()` and `resume_goal_campaign()` wrappers support
    non-linear multi-capability goals (repeated recon rounds, skipping optional
    capabilities, re-entering capabilities) and expose explicit resume errors
    (`approval_pending`, `await_pending`, `review_acknowledgement_required`, etc.).
- `AgentCampaign`/`AgentSession` model + migration `agent_goal_controls_001`:
  - `agent_campaigns.review_acknowledged` for success-criteria human review gates;
  - `agent_sessions.pause_requested` for operator pause semantics.

### Operator controls, revocation, and review gates

- `domain/agent_campaigns.py`:
  - `pause_agent_session()` (immediate pause for created sessions, pause flag honored
    between runtime turns) and `pause_agent_campaign()`;
  - `cancel_agent_campaign()` cancels non-terminal sessions and campaign with audit;
  - `acknowledge_campaign_review()` records success-criteria acknowledgement.
- Runtime:
  - `pause_requested` checked between turns → suspends `waiting_human` with
    `operator_pause`; resume clears pause without resetting progress/budget state;
  - default revocation gate (`enforce_revocation_gate` + creation-time
    `runtime_baseline`) detects removed authorization, removed baseline targets, or
    removed allow scope rules mid-run and terminates with `authorization_revoked` /
    `scope_revoked` (opt-in flag; existing non-goal campaigns unaffected);
  - success-criteria review gate: finishing `completed` when campaign has
    `success_criteria` and `review_acknowledged=false` suspends the finish action as
    `waiting_human` / `await_review` / `success_criteria_review_required`; resume
    without acknowledgement returns 409 `review_acknowledgement_required`; after
    `acknowledge_campaign_review`, resume settles the finish action and completes.
- API:
  - `POST /api/projects/{project_id}/agent-campaigns` (objective, success criteria,
    constraints, optional budget limits/default caps, no-progress policy, allowed
    agents, `start`),
  - `GET /api/projects/{project_id}/agent-campaigns`,
  - existing trace endpoint plus `pause`, `cancel`, `resume`, `acknowledge-review`
    control endpoints.
- Web UI: project page **Agent goal campaigns** section with campaign creation form
  (objective, success criteria, optional budget caps, start toggle), campaign table and
  pause/acknowledge-review/resume/cancel controls.
- Existing approval endpoints remain the approval control surface; budget ledger and
  limits persist across approval suspensions/resumptions.

### Verification at Phase 6 completion

```bash
uv run pytest                         # 261 passed, 6 postgres tests skipped
uv run ruff check .                   # clean
uv run mypy                           # clean, 115 source files
# fresh SQLite upgrade -> agent_goal_controls_001 (head) and downgrade verified
BROSKI_TEST_POSTGRES_URL=... uv run pytest -m postgres   # 6 passed
```

New Phase 6 tests (`tests/test_goal_campaigns.py`, 8 tests) cover API campaign
create/list + custom/default budget caps + state-driven multi-capability run, API
pause/cancel/ack controls, review gate acknowledgement/resume, authorization and scope
revocation mid-run termination, pause/resume preserving campaign state and budget
usage, approval suspension/resume budget preservation, repeated recon rounds without
false no-progress, and UI campaign creation/listing/cancel.

## 16. Phase 7 implemented — observability, trace UI, and provenance graph

### Trace and graph services (`domain/agent_trace.py`)

- `campaign_trace()` enriched with approvals, sessions with action transcripts, messages,
  blackboard, entity links, and counts.
- `campaign_budget_trace()` exposes grants (limits + used/reserved/remaining summaries),
  usage ledger events, and reservations.
- `campaign_approvals()` maps campaign tool jobs (from actions) to approval request
  payloads with job method/target/status context.
- `campaign_audit_events()` filters project audit events to campaign-associated entity
  ids and nested details ids.
- `provenance_graph()` derives nodes/edges without a graph DB:
  - nodes: campaign, sessions, actions, capability executions/requests, messages, jobs,
    evidence, findings, research items, validation records, reports, exploitation
    requests, assets/services/endpoints;
  - edges: campaign membership, session `delegated_to`, action `produced_by`, session →
    capability `executed`/`requested`, action → capability `performs`, session/message
    `sent`/`delivered_to`, references from entity links and action/message result ids;
  - entity URLs link to evidence/finding/research/validation/report/job/exploitation/
    project pages where available.
- `agent_session_trace()` returns session + actions + budget + messages + entity links.
- `analysis_findings` handoff now includes `finding_ids` for graph/UI links.

### APIs

- `GET /api/projects/{project_id}/agent-campaigns` list, detail endpoint,
  `/trace`, `/sessions`, `/sessions/{session_id}`, `/messages` (status/kind filters),
  `/blackboard` (namespace filter), `/budgets`, `/links`, `/graph`, `/approvals`,
  `/audit`.
- Session controls: `POST .../sessions/{session_id}/pause|cancel|resume`.
- Campaign controls already present: pause/cancel/resume/acknowledge-review; approval
  actions remain via existing `/api/approvals/{id}/approve|deny`.
- Audit filtering: `campaign_id` query added to `/api/projects/{id}/audit` and `/api/audit`.
- ACL path resolution extended for `/campaigns/{id}`, `/agent-campaigns/{id}`, and
  `/agent-sessions/{id}` paths.

### Web UI

- New global `/campaigns` list page in sidebar (**Agent campaigns**, active count badge).
- New `/campaigns/{campaign_id}` detail page:
  - hero stats and campaign pause/acknowledge-review/resume/cancel controls;
  - pending approvals with approve/deny forms and job links;
  - delegation tree with indented session cards, session pause/resume/cancel controls,
    status/outcome/termination reason, progress/no-progress streak, provider/token
    usage, last decision, and per-session transcript timeline with action/tool/capability
    results, progress deltas, job/report/evidence links;
  - budget meters per grant/dimension with reserved/remaining and usage ledger +
    reservation tables;
  - messages, shared blackboard, provenance graph nodes/edges (clickable entity links),
    and related audit events.
- Project detail campaign table links objectives to the campaign detail page.
- CSS additions for session cards, timeline, budget meters, and graph nodes/edges.

### Verification at Phase 7 completion

```bash
uv run pytest                         # 264 passed, 6 postgres tests skipped
uv run ruff check .                   # clean
uv run mypy                           # clean, 115 source files
# fresh SQLite upgrade unchanged at agent_goal_controls_001 (head)
BROSKI_TEST_POSTGRES_URL=... uv run pytest -m postgres   # 6 passed
```

New Phase 7 tests (`tests/test_agent_observability.py`, 3 tests) cover trace/budget/
provenance services, all campaign observability APIs, graph node/edge types & evidence/
finding links, campaign list/detail UI rendering & controls, pending approval API/UI
forms, audit filtering, ACL path resolution, and session control API endpoints.

## 17. Phase 8 implemented — hardening, concurrency, docs, and KG gate

### Security hardening and regressions

- Message payloads are capped (`MAX_MESSAGE_PAYLOAD_BYTES` 262144) and blackboard values
  capped (`MAX_BLACKBOARD_VALUE_BYTES` 262144) with explicit validation errors.
- Idempotent message send now handles concurrent unique-key races using a savepoint and
  returns the existing message; duplicate unique keys still fail safely.
- Regression coverage added (`tests/test_agent_hardening.py`, 4 tests):
  - prompt injection in tool output/blackboard cannot escalate capability/scope or leak
    sanitized body/header content; injection text cannot change allowed capabilities;
  - capability/scope expansion attempts, self-approval action attempts, and
    campaign-state/budget edit attempts are denied/invalid with no jobs/approvals and
    unchanged grants/scope rules;
  - evidence SHA-256 matches artifact bytes and is linked in job audit details; audit
    records are ORM-immutable; oversized message/blackboard payloads rejected;
  - mid-turn operator cancellation stops the session and cancelled expired leases are
    recovered as cancelled; normal expired leases are requeued.
- PostgreSQL concurrency tests expanded to 8 total: budget reservation race (3 workers,
  only within-limit reservations succeed) and idempotent message send race (two clients
  return one message).

### Concurrency, leases, and recovery

- Existing agent lease claim/heartbeat/recovery and Postgres `SKIP LOCKED` claims now
  covered by race tests for budget reservations and idempotent sends.
- Pause/cancel/ack/resume controls and revocation gate documented for operators.
- Default mode decided/confirmed: **deterministic workflow plans and presets remain the
  default and fallback**; agent-centric runtime/campaigns remain opt-in.

### Documentation and rollout

- README updated with agent-centric opt-in overview, API/UI surfaces, provider protocol,
  hardening summary, Postgres canonical runtime/testing, and updated verification counts.
- `docs/agent-workflows.md` extended with agent runtime loop, capability supervisor/goal
  campaign loop, and provenance graph derivation diagrams.
- `docs/deployment.md` updated with agent migrations, destructive rollback guidance, and
  agent runtime operations.
- `docs/knowledge-graph-gate.md` defines gate criteria and non-goals for future
  graph-powered/query capabilities; current graph view remains derived and read-only.

### Verification at Phase 8 completion

```bash
uv run pytest                         # 268 passed, 8 postgres tests skipped
uv run ruff check .                   # clean
uv run mypy                           # clean, 115 source files
# fresh SQLite upgrade unchanged at agent_goal_controls_001 (head)
BROSKI_TEST_POSTGRES_URL=... uv run pytest -m postgres   # 8 passed
```

## 18. Roadmap status

Phases 0–8 of the revised plan are implemented. The deterministic workflow engine remains
default; agent-centric campaigns are opt-in. Next gated milestone (separate approval):
read-only knowledge-graph capability/query tool after meeting `docs/knowledge-graph-gate.md`
criteria; continued operations hardening and optional native tool-calling adapters.
