# Acceptance Results

Last verified: 2026-12-27

Verification commands:

```bash
uv run pytest
uv run ruff check .
uv run mypy
```

Results: 153 tests passed, ruff clean, mypy clean (78 source files), fresh Alembic
upgrade through all revisions verified.

## Intent success criteria mapping

| Success criterion | Implementation / evidence | Automated checks |
|---|---|---|
| Finding extraction accuracy | CSV/JSON ingestion normalizer; labeled fixture with expected values | `tests/test_phase3.py::test_ingest_csv_pipeline_creates_findings_risk_and_agent_runs` (field accuracy threshold 1.0) |
| Evidence completeness | Raw report + proof evidence stored with SHA-256; findings reference evidence IDs | Same fixture test (evidence completeness threshold 1.0) + evidence hash tests in `test_phase2.py` |
| Vulnerability classification accuracy | CVE/CWE regex + normalization, severity derivation, CWE titles, CVSS banding | `test_phase3.py` fixture assertions; `test_ingestion`/API ingestion tests |
| False-positive identification quality | AI analysis fields (`likely_false_positive`, `false_positive_reason`) + validation states + conflict flagging | `test_phase3.py` fake-provider assertions; conflict -> `needs_review` tests |
| Risk prioritization consistency | Deterministic weighted formula + fixed priority thresholds; LLM rationale cannot override | `test_risk.py` exact score/priority tests; `test_phase3.py` priorities |
| Assessment workflow reliability | Live recon -> evidence/inventory -> ingest/agents -> report -> approve/publish; bounded recon loop with policy-gated actions | `test_phase4.py::test_end_to_end_live_recon_ingest_and_published_report`; `test_phase2.py` job tests; `test_recon_loop.py` |
| Report quality | Five report types from stored evidence/findings/risk; flagged warnings; Markdown/HTML export | `test_phase4.py` report type/export tests and HTML escaping test in `test_hardening.py` |
| Human reviewer acceptance | Finding/evidence validation endpoints; human review preserved on rerun; report approval/publish gates | `test_phase3.py::test_human_validation_endpoints_and_reanalysis_preservation`; `test_phase4.py` workflow tests |
| Scope enforcement reliability | Deterministic policy at submission and execution; DNS rebinding, redirects, metadata, loopback, additional/exclusion, port/protocol/method rules; audit on denials | `test_policy.py`, `test_scope.py`, `test_security_regression.py`, `test_phase2.py` redirect/recheck tests |

## Intent MVP requirements mapping

- Project creation and authorization/scope management: Phase 1 tests (`test_api.py`,
  `test_web.py`).
- Asset inventory ingestion and CSV/JSON report ingestion: Phase 3 tests
  (`test_phase3.py`).
- AI-powered vulnerability analysis, CVE/CVSS interpretation, agent orchestration:
  `agents/` pipeline + `test_phase3.py`.
- Evidence management and risk prioritization: `domain/evidence.py`, `domain/risk.py`,
  tests in Phase 2/3.
- Technical report generation (plus executive/attack surface/risk/remediation): Phase 4
  tests (`test_phase4.py`).
- Basic dashboard, execution logs, human approval workflows: Phase 4 UI tests; audit log
  and immutable triggers tests (`test_audit.py`, `test_hardening.py`).

## Product boundaries / caveats

- No autonomous exploitation, credential attacks, persistence, evasion, pivoting, or
  generic shell tool; prohibited methods are blocked in policy and no adapter exists.
- Bounded recon loop autonomy is limited to precomputed scope-authorized candidates;
  LLM may only pick a candidate index; approval-gated actions pause the loop.
- Persistent loop runtime records LoopRun/LoopStep history, supports explicit and worker
  auto-resume after approval, background queued loops, and cancellation with pending-job
  cleanup (covered by `tests/test_loop_persistence.py`).
- Skills are declarative methodology packs with manifest validation, config allowlist,
  prompt injection, and skill ID/version recorded in AgentRun and audit
  (`tests/test_skills.py`); skills never add capabilities or bypass gateway/policy.
- Katana (tier 2 scoped crawl) and Nuclei (tier 3 approval-gated, pinned safe-template
  allowlist, interactsh disabled) adapters are tested with fake binaries for argv,
  version-pin failures, parameter rejection, JSONL parsing/scope filtering, evidence
  hashing, and live finding persistence (`tests/test_external_adapters.py`).
- Master assessment orchestrator executes persisted dependency-chained plans through
  allowlisted typed tasks, LLM planner selection/fallback, recon-loop approval pause/
  resume, cancel cleanup, and draft-report generation (`tests/test_plans.py`); plans
  never approve approvals or publish reports.
- Background plan queue via worker, optional DAG `depends_on` dependencies, parallel
  ready-task scheduling with global/per-project concurrency caps, queued plan cancel, and
  invalid DAG fallback (`tests/test_plan_parallel.py`).
- Plan lease claims/heartbeats/expired-lease recovery, worker auto-resume of
  approval-paused plans, mid-run cancellation honoring `cancel_requested`, and PDF report
  export (`tests/test_plan_hardening_pdf.py`).
- Additional external adapters ffuf/httpx/naabu/subfinder through the fixed-argv contract
  with safe wordlist/config paths, parameter rejection, JSONL parsing/scope filtering,
  and hashed evidence (`tests/test_external_more.py`); real ffuf validated on loopback lab.
- Scheduled plans wait until due before worker claim; project summary/live hash endpoint;
  dashboard charts/filters/live polling assets; demo seed script and blog draft
  (`tests/test_ui_schedule.py`).
- Multi-user API keys, login cookie/logout, viewer/operator/admin RBAC, user management
  and key rotation, last-admin protection, unauthenticated 401/redirect behavior, and
  auth-disabled local compatibility (`tests/test_auth_rbac.py`).
- Master-loop P0: plan preflight passive/active fail-closed + audit; explicit decision
  objects; deterministic observation/gap correlation; bounded replanning with limits and
  provenance; report completion policy/warnings; deadline blocking (`tests/test_plan_loop_p0.py`).
- Master-loop P1/P2: task approval policy metadata; bounded retries with attempt tracking/
  non-retryable stops; decision history/audit counts; cancellation during observation;
  worker heartbeat during observation/replan; LLM budget exhaustion fallback
  (`tests/test_plan_loop_p1_p2.py`).
- Per-project ACLs (membership CRUD, auto-membership, access/write enforcement, admin
  override, list/audit/approval filtering, UI section) and reverse-proxy SSO header auth
  (`tests/test_acl_sso.py`); PostgreSQL optional extra/audit triggers and deployment guide.
- Orchestrator follow-ups: agent registry/dispatcher and API catalog agent IDs, runtime
  authorization revalidation, explicit decision actions, structured task-result schema,
  unavailable-agent fail-closed, and evidence review pause/acknowledge gate
  (`tests/test_orchestrator_recommendations.py`, P0 review gate).
- Workflow lifecycle: plan checkpoints (preflight/cycle/decision/finalize/archive),
  workflow version, finalized/archived metadata, archive endpoint/UI/idempotency and
  non-terminal rejection, approval action/requesting-agent metadata
  (`tests/test_plan_lifecycle.py`).
- Authorization records no longer carry validity dates (`valid_from`/`valid_until`):
  API/UI/report/schema/domain/model removal, policy presence check only, migration
  `0ca769c02b2f`; tests updated for missing-authorization preflight/runtime revocation.
- Multi-user auth/RBAC, external job queue, object storage, and container sandboxing are
  documented as future work in `docs/future-multi-user.md` and not implemented in v1.
- LLM calls are optional enrichment; live provider calls require API keys. Protocol
  behavior is tested with a mock HTTP transport and CLI bridge test; missing-key fallback
  is tested end to end.
- Report exports: Markdown and HTML. PDF is deferred.
- Nuclei/Katana integrations are planned in `plan.md` §9 with allowlist/pinned-template
  guardrails.
