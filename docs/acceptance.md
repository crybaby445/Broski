# Acceptance Results

Last verified: 2026-12-27

Verification commands:

```bash
uv run pytest
uv run ruff check .
uv run mypy
```

Results: 171 tests passed, ruff clean, mypy clean (88 source files), fresh Alembic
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
- `.env` auto-loading plus provider templates: DeepSeek, OpenAI, OpenRouter, LiteLLM,
  Anthropic/Claude, Bedrock (optional boto3 extra), Codex/OpenCode CLI bridges; provider
  factory defaults avoid DeepSeek base URL/key env leaking to other providers.
- Sidebar navigation + global collection pages (findings/assets/evidence/jobs/plans/
  loops/reports/audit) with ACL filtering (`tests/test_ui_sidebar.py`,
  `tests/test_acl_sso.py`), plus sidebar count badges, filters, pagination, inline/bulk
  validation.
- Reconnaissance expansion: 8 specialized passive recon agents/skills, recon suite
  API/UI, structured endpoint/coverage ledger (`recon_endpoints`/`recon_coverage`,
  migration `0bd19eb2a488`), gateway endpoint/coverage extraction, and expanded loop
  candidates (`tests/test_recon_agents.py`).
- Additional recon adapters: whatweb (passive JSON fingerprint), amass (passive
  subdomains), feroxbuster/gobuster (active content discovery with safe wordlist),
  wpscan/nikto (approval-gated web scanners with fixed flags); fake-binary contract tests
  + catalog/policy tiers (`tests/test_external_recon_tools.py`), live loopback validation
  for whatweb/feroxbuster/gobuster/nikto.
- Autonomous-first recon orchestration: planner/replanner payloads include recon
  snapshot/coverage/leads/gaps and orchestration mode; `recon_suite` composite task;
  recon-aware deterministic fallback; `/recon/run` trigger + UI form; persisted recon
  leads, loop-linked coverage, and report recon summaries (`tests/test_autonomous_recon.py`,
  migration `d92fd6799dc5`).
- Authorization method allowlist removed: models, migration `02cb2c6a6aed`, API schemas/
  routes, domain snapshots, UI form/table, reports, planner preflight, and loop planning
  no longer read `allowed_methods` from authorization records; orchestrator/loop method
  choices are bounded by registered capabilities, scope-rule methods, project denied
  methods, tiers/approvals, and prohibited methods, with derived scope-permitted methods
  exposed in recon snapshots/plans (`tests/test_api.py`, `test_policy.py`,
  `test_autonomous_recon.py`).
- Nuclei template catalog UI/API: `GET /api/nuclei/templates` discovers recursive YAML
  metadata (id/name/severity/tags/description/path) with `tag`/`severity`/`q` filters;
  project job form renders searchable template ID multi-select plus tag/severity
  checkboxes and merges selections into job parameters (conflicts with parameters JSON
  rejected) (`tests/test_external_adapters.py`).
- Nuclei template capability: default configured directory is now `nuclei-templates`
  scanned recursively (no runtime `safe-` allowlist), with per-job `templates` (template
  IDs), `tags`, and `severity` filters validated against the discovered directory;
  unknown IDs fail closed at execution and arbitrary paths/CLI flags remain rejected.
  Starter `safe/` pack remains as examples only (`tests/test_external_adapters.py`).
- Finding detail UI: finding titles link to `/findings/{id}` showing description, asset/
  CWE/CVE/CVSS metadata, deduplication info, risk scores/rationale/LLM rationale, linked
  evidence preview/download links, source job link, structured details JSON, and
  validation review form with note; validation redirects back to the detail page
  (`tests/test_web.py`).
- Tool result UI: job list tables (project and global) show expandable tool result JSON
  and evidence links; job detail pages show full result summaries, evidence metadata,
  parameters, and errors; loop steps link to job results with inline result previews;
  evidence detail pages render safe raw-output previews with download links
  (`tests/test_web.py`).
- Research intelligence phase: 6 passive research agents/skills (`research_intake`,
  `research_vuln`, `research_exposure`, `research_exploit`, `research_correlate`,
  `research_validate`), `research_suite` task and autonomous fallback ordering after
  recon, LLM-only research candidates grounded in local authoritative intel snapshot
  records and cited recon evidence, strict critic/verifier rejection of ungrounded
  claims, explicit `llm_unavailable`/`intel_unavailable` failure codes, `research_items`
  model + migration `research_items_001`,
  research APIs/UI/report section, and QA gating for LLM-generated candidates
  (`tests/test_research_phase.py`).
- Research UI integration: sidebar **Research** link with count badge, global `/research`
  collection page with search/validation filters/pagination, dedicated
  `/research/{id}` detail page (summary, CVEs/CWEs, exploitation context, references,
  validation steps, linked findings/evidence, structured payload), analyst validation
  form (`candidate`/`needs_review`/`supported`/`rejected` + note) with audit event,
  project research cards linking to detail pages (`tests/test_research_phase.py`,
  `test_ui_sidebar.py`).
- Validation phase: 5 deterministic validation agents/skills (`validation_intake`,
  `validation_evidence`, `validation_precondition`, `validation_qa`,
  `validation_strategy`), `validation_suite` task and autonomous fallback ordering after
  research, `ValidationRecord` model + migration `validation_records_001`, deterministic
  confirmation/refutation/inconclusive rules for headers, HTTP PUT, exposed paths,
  Tomcat/Apache CVE preconditions and exploitation context, research-item status sync,
  validation APIs/UI/global collection/detail and report Validation summary
  (`tests/test_validation_phase.py`).
- Validation UI integration follow-up: project hero shows validated-research ratio,
  project/global research tables display validation verdict badges linked to
  `/validation/{id}`, verdict status colors added for confirmed/refuted/inconclusive/
  candidate/error (`tests/test_validation_phase.py`, `test_research_phase.py`).
- Exploitation approval workflow: `ExploitationRequest` model + migration
  `exploitation_requests_001`, confirmed-validation-only gating, target/port/protocol
  matching, authorization/scope revalidation at request and approval, explicit
  confirmation + single-use TTL expiry, audit trail for requested/approved/denied/
  expired/outcome, operator-recorded outcome, API/UI/global collection/detail pages with
  safety plan fields; copilot creation/approval prepares a PoC and gates execution
  (`tests/test_exploitation_approval.py`).
- Exploitation execution phase (two modes): project `exploitation_mode` option
  (`copilot` default / `auto`, confirm-gated audited switch, migration
  `exploitation_execution_001`); deterministic non-destructive catalog PoCs
  (`domain/exploit_catalog.py`: httpd CVE-2021-41773/42013 traversal read, Tomcat
  CVE-2017-12617 PUT upload+rollback, Ghostcat CVE-2020-1938 AJP read) executed only via
  the gateway `exploit_poc` method against the policy-resolved IP with no redirects;
  gateway enforces an approved request at submission and rechecks confirmed verdict/
  scope/TTL/single-use before execution; worker auto-records outcome + hashed evidence;
  exploitation sweep endpoint and `exploitation_suite` plan task; copilot waits for
  approval, auto runs unattended; scope-drift/expiry/single-use/non-applicable gates;
  live lab HTTP/AJP server tests (`tests/test_exploitation_execution.py`).
- Operator-defined custom HTTP payloads (`custom-http-poc`): operator supplies
  method/path/headers/body/success-marker via request `parameters.payload`; validated
  (method allowlist, path/control-char/body-size/header checks), applies to any confirmed
  item, executed through the pinned client (no redirects, no shell/code execution);
  marker-based or 2xx outcome; gateway rechecks that the executed payload matches the
  approved request; confirmed-only/scope-drift/approval/TTL/single-use gates retained;
  custom payload form fields in the project UI
  (`tests/test_exploitation_execution.py`).
- Exploitation mode choice in the Authorization section: authorization upsert
  (`set_authorization`, API `AuthorizationUpsert`, and UI form) accepts
  `exploitation_mode` (copilot/auto) + `exploitation_mode_confirm`; auto requires explicit
  confirmation (validated before any write), mode change audited
  (`project.exploitation_mode_changed`), current mode shown in the Authorization table
  (`tests/test_api.py`, `tests/test_web.py`).
- Exploitation UI polish: project hero **Exploitation pending** stat, exploitation status
  count badges in the project section, required confirmation checkbox on approval form,
  outcome/status styling, and cross-links from research/validation detail pages
  (`tests/test_exploitation_approval.py`).
- Authorization document upload section removed from project detail UI and web route
  `/ui/projects/{id}/authorization/document`; authorization metadata no longer displays
  document filename/hash in the UI. The API upload endpoint/document model remain for
  backward compatibility (`tests/test_web.py`).
- Finding deletion UI: global findings page has per-row delete forms requiring
  confirmation and a bulk delete action using selected checkboxes + confirmation checkbox;
  `POST /ui/findings/{id}/delete` and `/ui/findings/bulk-delete` enforce confirmation,
  delete risk assessments via cascade, clean report/research/validation references, and
  record `finding.deleted` audit events (`tests/test_web.py`).
- Project rename UI: project detail **Project name** form posts to
  `POST /ui/projects/{id}/name`, updates via existing audited `project_service.update_project`
  (`project.updated`), redirects back to `#project-settings`, and validates non-empty names
  (`tests/test_web.py`).
- Project deletion UI: project detail danger-zone form and project-card delete
  disclosure require explicit confirm checkbox, route `POST /ui/projects/{id}/delete`
  enforces `ConfirmationRequiredError`, redirects to `/` after deletion, and API/audit
  behavior remains unchanged (`tests/test_web.py`).
- Multi-user auth/RBAC, external job queue, object storage, and container sandboxing are
  documented as future work in `docs/future-multi-user.md` and not implemented in v1.
- LLM calls are optional enrichment; live provider calls require API keys. Protocol
  behavior is tested with a mock HTTP transport and CLI bridge test; missing-key fallback
  is tested end to end.
- Report exports: Markdown and HTML. PDF is deferred.
- Nuclei/Katana integrations are planned in `plan.md` §9 with allowlist/pinned-template
  guardrails.
