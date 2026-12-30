# Broski AI

Autonomous **authorized** penetration-testing platform for security professionals.

Broski AI pairs deterministic scope and authorization enforcement with bounded, optional
LLM-assisted planning and analysis. It is local-first by default (FastAPI + SQLite +
server-rendered UI) and provides an approval-gated execution gateway, hashed evidence, an
append-only audit trail, report generation, persistent recon loops, master assessment
plans, and opt-in multi-user auth/RBAC/ACL support.

> **Authorized testing only.** Use Broski AI only against systems you own or have explicit
> written authorization to test. The platform enforces authorization/scope, approvals, and
> auditability, but the operator remains responsible for legal and ethical use.

## Contents

- [Status](#status)
- [Architecture](#architecture)
- [Agent-centric runtime (opt-in)](#agent-centric-runtime-opt-in)
- [Capabilities](#capabilities)
- [External tool adapters](#external-tool-adapters)
- [Quick start](#quick-start)
- [Step-by-step usage](#step-by-step-usage)
- [Configuration](#configuration)
- [Authentication, RBAC, and ACLs](#authentication-rbac-and-acls)
- [Assessment workflow](#assessment-workflow)
- [Master orchestrator controls](#master-orchestrator-controls)
- [Data, evidence, and audit](#data-evidence-and-audit)
- [API and UI reference](#api-and-ui-reference)
- [Testing and verification](#testing-and-verification)
- [Deployment](#deployment)
- [Project structure](#project-structure)
- [Documentation](#documentation)
- [Known limitations](#known-limitations)

## Status

- Version `0.1.0` (Python 3.11+).
- Verification at last update: **268 tests passed** (8 PostgreSQL integration tests
  skipped unless `BROSKI_TEST_POSTGRES_URL` is set), `ruff` clean, `mypy` clean
  (115 source files), fresh Alembic upgrade verified on SQLite and live PostgreSQL 18.
- Default mode: single operator on `127.0.0.1:8000`, SQLite, local artifacts, inline worker
  thread.
- Optional mode: multi-user API keys/RBAC/per-project ACLs, reverse-proxy SSO header,
  PostgreSQL driver/migrations/audit triggers, standalone worker.

## Architecture

```text
Browser / API client
        |
        v
FastAPI app (src/broski/api) + server-rendered web UI (src/broski/web)
        |  auth middleware: local mode | API key/cookie | trusted SSO header
        |  project ACL checks; rate/limits; route handlers
        v
Domain services (src/broski/domain)
  projects / authorization / scope / policy / jobs / evidence / inventory
  findings / risk / ingestion / reports / loops / plans / users / ACL / summary
        |
        +--> Tool gateway (src/broski/tools/gateway.py)
        |      deterministic policy check -> approval gate -> adapter -> evidence/audit
        |
        +--> Agents (src/broski/agents)
               OrchestratorAgent -> Recon / Vuln / Evidence / Risk specialists
               Recon loop planner -> scope-authorized candidate actions
               Master orchestrator -> persistent plans, DAG tasks, replanning
               Providers (DeepSeek/OpenAI-compatible/Anthropic/CLI bridges) + budgets
        |
        v
SQLAlchemy models + Alembic migrations (SQLite default, PostgreSQL supported)
  audit_events append-only (ORM guard + DB triggers)
  evidence files under data/artifacts with SHA-256
```

Key design boundaries:

- **Deterministic safety first:** scope, authorization, policy, approvals, evidence, and
  audit live outside the LLM. Agents and planners only choose from validated task/action
  catalogs.
- **One execution path:** all active tools run through the gateway with fixed argv and no
  shell. There is no arbitrary command runner.
- **Human gates:** approval-gated job methods pause loops/plans; reports require explicit
  approval and publish steps; unverified findings require acknowledgement at publish time.
- **Graceful LLM degradation:** missing keys, invalid responses, or exhausted budgets fall
  back deterministically and record errors in `llm_errors`.

## Agent-centric runtime (opt-in)

The deterministic workflow engine (plans, recon loops, suites, presets) remains the
**default and safe fallback**. Agent-centric goal execution is **opt-in** and built on
the same domain services, gateway, approvals, evidence, and audit boundaries:

- **Bounded agent runtime** (`agents/runtime.py`): one validated action per turn
  (`request_tool`, `send_message`, `update_blackboard`, `update_campaign_state`,
  `delegate`, `await_result`, `ask_human`, `finish`), turn/tool/token/time budgets,
  hierarchical reservation ledger, deterministic termination evaluator, no-progress
  detection, pause/cancel/resume, approval suspension/resumption, and human review gates.
- **Capability catalog** (`domain/capabilities.py`): all seven domains (recon, analysis,
  research, validation, exploitation, evidence, reporting) with passive domain
  capabilities plus tool-backed capabilities derived from gateway policy metadata.
  `GET /api/agent-capabilities` lists the catalog. Active/consequential tools still only
  execute through the gateway (`request_tool`); exploitation remains confirmed-only.
- **Capability-backed agents** (`agents/capability_agents.py`, `agents/registry.py`):
  `recon_agent` (passive analysis + optional active tool capabilities), `analysis_agent`,
  `research_agent`, `validation_agent`, `evidence_agent`, `exploitation_agent`,
  `reporting_agent`, plus the M1 passive `recon_specialist`/`research_specialist` and the
  coordination-only `supervisor`.
- **Supervisor & goal campaigns** (`agents/minimal_supervisor.py`,
  `agents/capability_supervisor.py`): state-driven delegation/await/replanning,
  parent-child budgets with default caps, delegation depth/child/concurrency limits,
  operator controls, scope/authorization revocation gate, success-criteria review gate,
  and deterministic workflow presets (`agents/workflow_presets.py`) as fallback.
- **Messaging/blackboard** (`domain/agent_messages.py`, `domain/agent_blackboard.py`):
  idempotent messages, typed handoffs, inbox/wait/wake, versioned blackboard, Postgres
  `FOR UPDATE SKIP LOCKED` claims, and payload size limits.
- **Observability/UI** (`domain/agent_trace.py`): campaign/session trace APIs, budget
  ledger, approvals, provenance graph derived from sessions/messages/actions/entity links
  (no graph DB), `/campaigns` list and `/campaigns/{id}` detail UI with delegation tree,
  transcript timeline, budget meters, approvals, graph, and related audit events.
- **Provider protocol:** provider-agnostic strict JSON action envelopes (validated via
  Pydantic) work across all current text-only providers; native tool-calling adapters are
  optional future enhancements. Invalid/unavailable provider output degrades to bounded
  determinism.
- **Rollout/default mode:** deterministic plans/presets remain the default; agent
  campaigns and `agent_loop` are opt-in. Hardening covers prompt injection attempts,
  capability escalation, scope/self-approval/budget-edit attempts, payload limits,
  evidence hash/audit integrity, concurrency races, cancellation, and lease recovery.
  See `docs/agent-centric-design.md`, `docs/agent-workflows.md`,
  `docs/knowledge-graph-gate.md`, and `docs/deployment.md` (migrations/rollback).

### Projects, authorization, and scope

- Create/update/delete projects; deletion requires explicit confirmation.
- Structured authorization record: authorizer, approval reference, authorized targets;
  replacing requires confirmation. Assessment methods are chosen dynamically by the
  planner/orchestrator within registered capabilities, scope rules, and restrictions.
  Optional authorization document upload is hashed with SHA-256.
- Confirmed allow/exclude scope rules with target type (`cidr`, `ip`, `domain`), ports,
  protocols, methods, rate, and concurrency limits.
- Project restrictions: denied methods, step/job budgets, runtime/rate/concurrency caps,
  plan task concurrency cap.
- Deterministic policy engine checks authorization presence/targets, scope rules, risk
  tiers, prohibited methods, budgets, DNS rebinding/exclusions, metadata/loopback/link-local
  rules, and redirect escapes. Exposed at
  `POST /api/projects/{id}/policy/evaluate`; catalog at `GET /api/methods`.

### Project templates and Assessment runs

- `/projects` is the project-template catalog (search/filter, latest assessment, clone/
  archive/delete actions). Templates are created on `/projects/new` with a three-step flow:
  basics & goal (optional **Description** plus mandatory **Goal**), authorization & scope,
  review & launch. The scope step puts the target
  URL helper first, collapses methods/limits/exclusions/authorization-document upload under
  Advanced, and shows auto-exploit confirmation only in `auto` mode. **Save template**
  stores the configuration and **Save & start first assessment** runs server preflight
  (`POST /api/projects/preflight`) before launching Assessment #1; validation errors
  preserve the entered form values.

- **Project** is the reusable template: name/client/owner, team members, authorization
  record, scope rules, restrictions, default objective/goals, default max tasks, default
  recon-loop flag, default orchestration mode, and default exploitation mode.
- **Assessment** is one independent execution of a project. Creating a run freezes
  authorization, scope, goals and execution defaults into snapshots; project template edits
  affect future runs only. Runtime state is assessment-scoped: plans/tasks, loops, jobs,
  approvals, evidence, assets/services, recon, research, validation, exploitation, findings,
  risk, reports, agent campaigns/sessions/budgets, messages, blackboard, entity links, and
  audit entries.
- API:
  - `GET/POST /api/projects/{project_id}/assessments` — list runs or create/start a new
    assessment (`objective`, `goals`, `label`, `exploitation_mode`, `orchestration_mode`,
    `max_tasks`, `allow_recon_loop`, `start`, `background`).
  - `GET /api/assessments/{assessment_id}`; `POST .../cancel`; `POST .../archive`.
  - Assessment-scoped reads/actions: `GET /api/assessments/{id}/summary`, `/findings`,
    `/evidence`, `/jobs`, `/assets`, `/services`, `/reports`, `/plans`, `/loops`,
    `/research-items`, `/validation-records`, `/exploitation-requests`, `/approvals`,
    `/recon-endpoints`, `/recon-leads`, `/recon-coverage`, `/audit`; writes include
    `POST /api/assessments/{id}/plans`, `/jobs`, `/research/run`, `/validation/run`,
    `/exploitation/run`, `/reports`.
  - Legacy project runtime routes remain supported and resolve the latest assessment;
    append `?assessment_id=` to target a specific run.
- UI: project page now hosts **Start new assessment**, template defaults, and run history;
  `/assessments/{id}` shows that run’s findings, evidence, plans, jobs, reports, and audit.
- Existing project data migrates to one **Initial assessment** per project; every new run
  after that is stored separately.

### Jobs, approvals, evidence, and inventory

- DB-backed job queue with statuses and approval requests; worker priority is queued
  **plans → loops → jobs**.
- Policy is evaluated at submission and re-evaluated immediately before execution (fresh
  scope, authorization, DNS resolution, and approval checks).
- Approval-required methods create `pending_approval` jobs; approve/deny endpoints and UI
  forms retain decision reasons. Denied jobs are audited and never executed.
- Evidence artifacts are stored under `data/artifacts/` with SHA-256 hashes; raw adapter
  output is preserved as hashed JSON/text evidence.
- Assets and services are upserted from adapter observations; findings link evidence IDs
  and sources.
- Per-job workspace/temp directory, timeouts, output caps, and rate/concurrency limits.

### Report ingestion, findings, and analysis agents

- CSV/JSON ingestion (`POST /api/projects/{id}/ingest`, multipart `file`): field alias
  normalization, CVE/CWE/CVSS/severity parsing, asset upsert, raw report evidence and
  per-record proof evidence.
- Deterministic dedupe fingerprint per project; duplicates merge evidence/CVE refs,
  increment `dedupe_count`, keep higher severity/CVSS, and record conflicts.
- Specialist agents run on ingest and can be re-run with `POST /api/projects/{id}/analyze`:
  - `recon`: inventory summary and information gaps.
  - `vuln_analyst`: CVE/CWE/CVSS interpretation and optional LLM enrichment/triage.
  - `evidence_validator`: validation status from evidence presence/conflicts; preserves
    human decisions.
  - `risk_analyst`: deterministic weighted risk score/priority plus optional LLM
    rationale that never overrides computed values.
- Every agent run is stored in `agent_runs` with status, input/output summaries,
  provider/model, skill/version, token usage, timing, and errors; audit `agent.run`.
- Human review endpoints: finding validation (`unverified`, `supported`, `needs_review`,
  `verified`, `rejected`) and evidence validation (`unvalidated`, `supported`,
  `contradictory`, `verified`, `rejected`).

### Exploitation phase (catalog PoCs + custom payloads, two modes)

- **Confirmed-only:** exploitation runs only against **confirmed** validation results,
  with target/port/protocol matching the confirmed asset and authorization/scope
  revalidation. Two payload sources:
  - **Fixed catalog PoCs** (`domain/exploit_catalog.py`), non-destructive:
    `httpd-cve-2021-41773-poc` (path-traversal file read, also covers CVE-2021-42013),
    `tomcat-cve-2017-12617-poc` (PUT marker upload + verify + delete rollback), and
    `tomcat-cve-2020-1938-poc` (Ghostcat AJP `WEB-INF/web.xml` read). Catalog PoCs must
    match the item's CVE/knowledge key.
  - **Operator-defined custom HTTP payloads** (`custom-http-poc`): an operator supplies
    the HTTP request shape (method, path, headers, body, optional success marker) via the
    request `parameters.payload`. Applies to any confirmed item. Success = marker found
    (or a 2xx response when no marker is set).
- **Safety boundary:** payloads are HTTP requests executed through the pinned client
  against the policy-resolved IP with no redirects. **No shell or arbitrary code execution
  on the worker host is accepted.** Authorization, scope, approval (copilot), TTL,
  single-use, budgets, and audit gates apply to catalog and custom payloads alike.
- **Project mode option** (`projects.exploitation_mode`, default `copilot`):
  - **`copilot`** — prepare the exploit/PoC plan and wait for explicit operator approval
    before executing. Approving a request authorizes a single-use gateway execution.
  - **`auto`** — prepare and execute PoCs without human intervention, still bounded by
    authorization, scope, policy rechecks, approval TTL, budgets, and audit. Switching to
    `auto` requires explicit `confirm=true` and is audited
    (`project.exploitation_mode_changed`).
  - Choose the mode in the project **Authorization** section when creating/authorizing a
    project (`exploitation_mode` + `exploitation_mode_confirm` on the authorization
    upsert), or later via the mode selector / `PUT /api/projects/{id}/exploitation/mode`.
- **One execution path:** PoCs run only through the tool gateway as the `exploit_poc`
  method (risk tier 3). The gateway enforces an approved exploitation request at
  submission **and** re-checks it immediately before execution (fresh scope/DNS,
  confirmed verdict, TTL, single-use, and — for custom payloads — that the payload matches
  the approved request). Every step is preserved as SHA-256-hashed `exploit_poc` evidence.
- **Model + migrations:** `exploitation_requests` (`exploitation_requests_001` +
  `exploitation_execution_001`) stores validation/research links, target/port/protocol,
  action, PoC plan (including the custom payload), mode, linked job, expected evidence,
  rollback plan, stop conditions, approval decision/TTL/self-approval flag,
  scope/validation snapshots, evidence IDs, and outcome
  (`success`/`failure`/`inconclusive`). The worker records the outcome automatically after
  execution (`exploitation.executed`).
- **Approval rules:** only `confirmed` validation records are eligible; target/port/
  protocol must match the validation record and pass authorization/scope revalidation.
  Copilot approval requires `confirm=true` and sets a 30-minute default TTL (1–240
  minutes). Denied/expired/already-executed requests cannot run.
- **Sweep + plans:** `POST /api/projects/{id}/exploitation/run` prepares requests for all
  confirmed results with applicable catalog PoCs (auto mode executes, copilot queues for
  approval). The `exploitation_suite` plan task does the same inside master plans; it is
  opt-in (not part of the conservative deterministic fallback plan). Custom payloads are
  operator-initiated per request (not auto-generated by the sweep/planner).
- **API/UI:** `GET /api/exploitation/catalog`, `PUT /api/projects/{id}/exploitation/mode`,
  `POST/GET /api/projects/{id}/exploitation/requests`, `POST .../exploitation/run`,
  `/api/exploitation/requests/{id}` + `approve`/`deny`/`execute`/`outcome`; project
  **Exploitation** section with mode selector, sweep button, catalog/custom PoC form and
  request table; global `/exploitation` collection; `/exploitation/{id}` detail page with
  PoC plan, safety plan, approval form, execution job/evidence, and outcome.

### Validation capabilities

- **Validation agents** (`agents/validation_specialists.py`, registered tasks):
  `validation_intake` (confirmation queue/gaps), `validation_evidence` (deterministic
  evidence-based confirmation/refutation/inconclusive verdicts for every research item),
  `validation_precondition` (version/header/PUT/AJP/CGI precondition checks),
  `validation_qa` (evidence-link/rationale/confidence QA) and `validation_strategy`
  (confirmed/refuted/unconfirmed summary and safe next checks).
- **Validation records:** `validation_records` table (migration `validation_records_001`)
  stores one latest record per research item with verdict (`confirmed`, `refuted`,
  `inconclusive`, `needs_review`, `error`), confidence, method, rationale, evidence/
  finding links, precondition checks/details, source agent and timestamps. Confirmation
  updates the research item validation status (`supported`/`rejected`/`needs_review`).
- **Safety boundary:** validation is evidence/confirmation only; no exploit payloads,
  credential attacks, persistence, or destructive requests. Active validation remains
  operator-approved and scope-gated.
- **Orchestration/UI/reporting:** `validation_suite` and individual validation tasks are
  in the plan catalog; autonomous fallback runs recon → research → validation → analysis
  → report. Project UI has **Run validation agents**, verdict counts/gaps and records;
  sidebar **Validation** opens a global collection; detail pages show rationale,
  precondition checks, links and structured details; reports include a Validation
  summary section.

### Research intelligence capabilities

- **Research agents** (`agents/research_specialists.py`, registered tasks):
  `research_intake` (recon dossier/fingerprint handoff), `research_vuln` (product/version
  fingerprints and findings → vulnerability/CVE/CWE candidates), `research_exposure`
  (management interfaces, default content, permissive methods, missing headers),
  `research_exploit` (known exploitation/public PoC context and validation
  preconditions), `research_correlate` (asset/finding/evidence correlation and gaps), and
  `research_validate` (evidence/reference/identifier QA and confidence gating).
- **Research records:** `research_items` table stores type, title, summary, CVE/CWE/CVSS,
  confidence, known-exploitation context, references, linked findings/evidence, validation
  status, dedupe fingerprint, and structured details/validation steps
  (`GET /api/projects/{id}/research`, `/research/items`, `/research/{item_id}`).
- **Deterministic knowledge base:** `domain/research_knowledge.py` matches Tomcat/Apache
  version fingerprints and exposure patterns (manager/examples/docs, PUT, missing
  headers) to cited CVEs/exposures with preconditions and validation guidance. LLM
  research candidates are marked low-confidence/`needs_review` by QA.
- **Orchestration/UI/reporting:** `research_suite` composite task and individual research
  tasks are in the plan catalog; autonomous fallback runs recon → research → analysis →
  report. Project UI includes **Run research agents**, research gaps, and expandable item
  cards linking to `/research/{id}`; sidebar **Research** opens a global filtered
  collection page; detail pages show evidence/reference links and analyst validation
  actions (`candidate`/`needs_review`/`supported`/`rejected`); reports include a Research
  intelligence section. No tool execution occurs in research agents; validation remains
  operator-approved and scope-gated.

### Reconnaissance capabilities

- **Specialized passive recon agents** (`agents/recon_specialists.py`, registered tasks):
  `recon_intake` (scope roots/seed matrix/gaps), `recon_dns` (domain/DNS coverage and
  resolution relationships), `recon_web` (HTTP/TLS services, endpoints, technologies),
  `recon_ports` (services/open ports/products and uncovered assets), `recon_content`
  (recorded endpoints/paths/sources), `recon_correlate` (asset/service/endpoint/coverage
  correlation), `recon_plan` (gap-driven next-action suggestions only), and
  `recon_validate` (evidence/coverage/metadata QA). These are passive analyzers over
  stored inventory/evidence; they never execute tools or expand scope.
- **Recon skills:** `recon-intake`, `recon-dns-subdomain`, `recon-web-fingerprint`,
  `recon-port-service`, `recon-content-discovery`, `recon-correlation`, `recon-strategy`,
  and `recon-evidence-qa`, alongside existing `recon-inventory` and
  `recon-loop-planning`.
- **Structured recon data:** `recon_endpoints` (URL/path/status/title/content-type/
  technology/source/evidence refs) and `recon_coverage` (method/target/port/protocol/
  status/job/result counts) tables; gateway job results extract endpoint/coverage records
  and project UI shows a **Reconnaissance surface** section (gaps, endpoints, coverage
  ledger, **Run recon agents**).
- **Recon suite API/UI:** `POST /api/projects/{id}/recon/analyze` runs the passive recon
  agent suite; `GET /api/projects/{id}/recon`, `/recon/endpoints`, `/recon/coverage`,
  `/recon/leads` return snapshot/coverage/lead data. UI form posts to
  `/ui/projects/{id}/recon/analyze`.
- **Autonomous recon orchestration:** `POST /api/projects/{id}/recon/run` (UI form
  **Run autonomous recon**) creates an `orchestration_mode="autonomous"` plan. Planner
  and replanner payloads include recon snapshot/gaps/coverage/leads and remaining
  limits; LLM planning/replanning is primary, with a recon-aware deterministic fallback
  (`recon_loop` when allowed → `recon_suite` composite task → analysis_vuln/evidence/risk
  → draft report). Standard mode preserves the legacy fallback. `recon_suite` is a
  registered composite task running all eight passive recon agents; leads from
  subfinder/amass are persisted in `recon_leads`; coverage rows are linked to loop runs;
  technical/attack-surface reports include a Reconnaissance summary (coverage, endpoints,
  leads, gaps). Migration `d92fd6799dc5`.
- **Recon loop:** `POST /api/projects/{id}/loops/recon` (or dashboard form) runs a bounded
  planner/observe/act loop (`max_iterations` 1-10); candidates are derived
  deterministically from authorized targets/inventory/scope rules, including
  `dns_lookup`, `subfinder`, `amass`, `http_get`, `httpx`, `whatweb`, `tls_check`,
  `nmap`, `naabu`, `dir_enum`, `ffuf`, `feroxbuster`, `gobuster`, `katana`, `wpscan`,
  `nikto`, `vuln_scan`, `nuclei` (pending installed/configured binaries); duplicate jobs
  are suppressed. Optional LLM planner only selects a candidate index; failures fall
  back deterministically. Every action goes through the gateway; approval-gated jobs
  pause the loop; supports background, cancel, resume, persisted `LoopRun`/`LoopStep`
  history, and loop detail page `/loops/{id}`.

### Master assessment plans

- Persistent plans with typed task catalog: `analysis_recon`, `analysis_vuln`,
  `analysis_evidence`, `analysis_risk`, opt-in `recon_loop`, and `report_generate`
  (draft only).
- Planner: deterministic default task graph or optional LLM planner constrained to the
  allowlisted catalog and skill `assessment-orchestration`; invalid output falls back
  deterministically.
- DAG dependencies (`depends_on` 1-based earlier task indexes; omitted chains to previous
  task, `[]` independent), parallel execution with concurrency caps (global
  `plans.max_concurrent_tasks` and per-project `restrictions.max_concurrent_plan_tasks`).
- Background queued execution, scheduling (`scheduled_for`), worker leases/heartbeats,
  expired-lease recovery, approval pause/resume, auto-resume after approval, cooperative
  mid-run cancellation.
- Preflight validation, deterministic observation/gap correlation, explicit decisions,
  bounded replanning, retries, deadline/cycle/replan/task limits, and decision history.
  See [Master orchestrator controls](#master-orchestrator-controls).
- Plan detail page `/plans/{id}` shows task graph, attempts, artifacts, preflight,
  limits, decisions, report status, and resume/cancel controls.

### Reports

- Five deterministic report types: `technical`, `executive`, `attack_surface`, `risk`,
  `remediation` (CWE-based remediation guidance).
- Reports include authorization/scope summary, findings, evidence hashes, risk component
  breakdowns, and explicit warnings for `unverified`/`needs_review` findings.
- Lifecycle: `draft` → `approved` (confirmed) → `published` (confirmed, previously
  approved, `acknowledge_unverified` if flagged findings exist; flags recomputed at
  publish time). Events audited (`report.generated/approved/published`).
- Export: Markdown/HTML/PDF via `GET /api/reports/{id}/export?format=markdown|html|pdf`
  (safe HTML renderer; dependency-free PDF renderer). UI page `/reports/{id}` includes
  **Download PDF**, approve, and publish controls.

### Skills and external adapters

- Declarative skill packs under `skills/<id>/` (`manifest.yaml` + `SKILL.md`):
  `assessment-orchestration`, `recon-inventory`, `recon-intake`, `recon-dns-subdomain`,
  `recon-web-fingerprint`, `recon-port-service`, `recon-content-discovery`,
  `recon-correlation`, `recon-strategy`, `recon-evidence-qa`, `recon-loop-planning`,
  `vuln-triage`, `evidence-validation`, `risk-analysis`.
- Manifests are validated (unknown fields, ID/semver, agents, methods, schemas, files);
  config allowlist supported; disabled/invalid skills are reported by API/UI and excluded.
- Skills shape prompts/methodology only; they never grant methods, change scope, bypass
  policy, or skip approvals. `AgentRun` and audit store skill ID/version.
- External adapter contract: configured binary path, optional expected version pin,
  fixed argv (no shell), parameter allowlist, temp workspace, minimal environment,
  timeout/output caps, JSONL parsing, target host/port filtering, and raw output hashed as
  evidence.

### Dashboard and operator experience

- Persistent **left navigation sidebar** (responsive horizontal bar on small screens) with
  a **+ New assessment** action and links grouped as Workspace (Projects, Findings, Assets
  & services, Evidence), Operations (Jobs & approvals, Assessment plans, Recon loops,
  Reports), and Governance (Audit log, Skills, API docs). Active page highlighting uses
  `aria-current="page"`.
- **Sidebar count badges** (ACL-aware): accessible project/finding/asset/evidence counts,
  pending approvals/active jobs, active plans/loops, and draft reports via
  `domain/nav.py` in middleware.
- **Global collection pages** across all accessible projects (ACL-filtered): `/findings`,
  `/assets`, `/evidence`, `/jobs`, `/plans`, `/loops`, `/reports`, `/audit`; each row links
  back to the relevant project section/detail page. Collections include client-side
  search/status filters, server-side pagination (`page`/`per_page`, up to 200), safe
  inline review/approval forms, and bulk validation actions on Findings and Evidence.
- Offensive-security dark console UI with mission stats, status badges, quick navigation,
  tables, forms, and validation.
- Project detail sections: authorization, scope, members, assets/services, ingestion,
  jobs/approvals, loops, plans, findings, evidence, risk overview, reports, audit.
- Risk priority bar chart; client-side search/status filters for jobs, findings, and
  evidence; live polling via `GET /api/projects/{id}/summary` every 5 seconds
  (`/static/app.js`), active/idle indicator and reload on state-hash change.
- Pages: `/` projects, `/findings`, `/assets`, `/evidence`, `/jobs`, `/plans`, `/loops`,
  `/reports`, `/audit`, `/projects/{id}`, `/plans/{id}`, `/loops/{id}`, `/reports/{id}`,
  `/skills`, `/login`; docs at `/docs`; health at `/healthz`.
- No frontend build step or CDN dependency; static assets are `app.css` and `app.js`.
- Optional demo seed: `make seed-demo` / `scripts/seed_demo.py` creates a local
  "Demo Assessment" project with authorization, scope, sample findings, analysis, and two
  reports. Run only on local/dev data.

## External tool adapters

| Method | Tier | Approval | Implementation / notes |
|---|---|---|---|
| `dns_lookup` | 1 passive | no | Built-in DNS lookup/resolution checks |
| `subfinder` | 1 passive | no | External fixed argv; JSONL subdomain discovery leads; only authorized target asset upserted |
| `amass` | 1 passive | no | Fixed `enum -passive -d <domain>`; text subdomain leads; domain-only target; no arbitrary flags |
| `http_get` | 1 passive | no | Built-in HTTP GET; connects to policy-resolved IP with Host/SNI checks; redirects rechecked |
| `httpx` | 1 passive | no | ProjectDiscovery-style flags; JSONL URL/status/title/webserver/tech parsing + scope filter |
| `whatweb` | 1 passive | no | Fixed aggression-1 WhatWeb JSON log; technology/plugin fingerprint parsing + scope filter |
| `tls_check` | 1 passive | no | Built-in TLS handshake/certificate summary |
| `nmap` | 2 active | no | Fixed-argv port/service discovery within scope limits |
| `dir_enum` | 2 active | no | Built-in allowlisted path discovery with rate limiting |
| `ffuf` | 2 active | no | Fixed argv with configured safe wordlist (`wordlists/common.txt`), JSONL, base64 `FUZZ` decoding |
| `feroxbuster` | 2 active | no | Fixed argv JSON mode, no recursion/state, configured safe wordlist, scope filtering |
| `gobuster` | 2 active | no | Fixed `dir` mode, expanded URLs, configured safe wordlist, status-code allowlist, scope filtering |
| `naabu` | 2 active | no | Fixed argv host/port discovery; explicit scoped port or configured top-ports; JSONL service observations |
| `katana` | 2 active | no | Fixed-argv scoped crawl; JSONL endpoints filtered to target host/port |
| `wpscan` | 3 consequential | yes | Approval-gated fixed stealthy JSON mode, no update, configured max threads; WordPress surface metadata |
| `nikto` | 3 consequential | yes | Approval-gated fixed tuning `123b`/timeout/maxtime, non-interactive text parsing; info findings persisted unverified |
| `vuln_scan` | 3 consequential | yes | Built-in allowlisted read-only templates only |
| `nuclei` | 3 consequential | yes | Fixed argv, full configured templates dir (`nuclei-templates` by default), optional per-job `templates`/`tags`/`severity` filters, `-no-interactsh -duc`; JSONL findings persisted |
| `exploit_poc` | 3 consequential | copilot: yes / auto: no | Fixed catalog PoCs or operator-defined custom HTTP payloads, bound to an approved exploitation request for a confirmed validation result; connects to policy-resolved IP, no redirects, no shell/code execution; hashed `exploit_poc` evidence + auto outcome |

- No arbitrary command runner, shell interpolation, caller-provided wordlists/template
  paths, or targets. Prohibited methods (`exploit`, `shell`, `credential_attack`,
  `brute_force`, `persistence`, `evasion`, `pivot`, `data_exfiltration`, etc.) are blocked
  in policy and have no adapters.
- Live validation in the development environment: **Nuclei v3.8.0**, **ffuf 2.1.0-dev**,
  **WhatWeb 0.6.4**, **feroxbuster 2.13.1**, **gobuster 3.8.2**, and **Nikto 2.6.0** were
  validated against loopback lab targets. `amass` is wrapped by a host script requiring
  system libpostal data (not live-validated here); `wpscan` is contract-tested only;
  `katana`, `naabu`, `subfinder`, and ProjectDiscovery `httpx` were not installed and are
  contract-tested with fake binaries until installed and validated. The `httpx` binary
  must be ProjectDiscovery's CLI, not the Python `httpx` package CLI.
- Nuclei templates: see [nuclei-templates/README.md](nuclei-templates/README.md). The
  adapter runs every template under `tools.nuclei_templates_dir` by default; approved
  jobs can narrow with `parameters.templates` (template IDs), `tags`, or `severity`.
  Catalog discovery is available at `GET /api/nuclei/templates` (`tag`, `severity`, `q`
  filters) and in the project job form as searchable template IDs/tag/severity selectors.
  The existing `safe/` pack is a starter set, not a runtime restriction. Wordlist notes:
  [wordlists/README.md](wordlists/README.md).

## Quick start

Requirements: Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --extra dev
make migrate        # or: uv run alembic upgrade head
make run            # or: uv run broski
```

Open:

- Web UI: http://127.0.0.1:8000/
- API docs: http://127.0.0.1:8000/docs
- Health: http://127.0.0.1:8000/healthz

Make targets:

| Target | Command | Purpose |
|---|---|---|
| `install` | `uv sync --extra dev` | Install with dev tools |
| `run` | `uv run broski` | Start web app + inline worker |
| `worker` | `uv run broski --worker` | Standalone worker process |
| `test` | `uv run pytest` | Test suite |
| `lint` | `uv run ruff check .` | Lint |
| `typecheck` | `uv run mypy` | Strict type check (`src`) |
| `check` | lint + typecheck + test | Full verification |
| `migrate` | `uv run alembic upgrade head` | Apply database migrations |
| `seed-demo` | `uv run python scripts/seed_demo.py` | Optional local demo project |
| `lab-up` / `lab-down` | `docker compose -f compose.lab.yml ...` | Loopback HTTP lab on `127.0.0.1:8080` (requires Docker) |

CLI options:

```bash
uv run broski --host 127.0.0.1 --port 8000 --config-dir config
uv run broski --worker
uv run broski --create-user alice --role admin --display-name "Alice"
```

`--role` choices for `--create-user`: `admin`, `operator` (default), `viewer`.

Runtime data lives under `data/` (SQLite database, `artifacts/`, logs, tmp) and is
gitignored, along with `config/local.yaml`, `.env`, `.env.*` (except `.env.example`), and
`docs/build-log/`. The app initializes its schema on startup; use `alembic upgrade head`
for managed schema changes.

Create `.env` from `.env.example` for secrets/provider settings (for example
`DEEPSEEK_API_KEY=...`); `.env` is loaded automatically from the repo/config root and is
gitignored. Existing shell environment variables take precedence over `.env` values, and
`BROSKI_ENV_FILE=/path/to/file` can point to an explicit env file. `config/local.yaml` is
an alternative for non-secret overrides.

Optional extras:

```bash
uv sync --extra anthropic    # Anthropic provider
uv sync --extra bedrock      # AWS Bedrock provider (boto3)
uv sync --extra postgres     # PostgreSQL driver (psycopg)
```

To run a standalone worker, set `worker.inline: false` (e.g. in `config/local.yaml`) and
run `uv run broski --worker`. Worker priority: queued plans, then queued loops, then queued
jobs.

## Step-by-step usage

This walkthrough goes from LLM configuration through creating an assessment, authorizing
scope, executing jobs/plans, and producing a report. Replace `$BASE` with
`http://127.0.0.1:8000` and `$PROJECT_ID` with the ID returned when creating the project.

### 1. Configure the LLM (optional but recommended)

The default provider is DeepSeek via an OpenAI-compatible API. The easiest way to keep
secrets out of git is a local `.env` file (already gitignored; copy `.env.example`,
which contains templates for DeepSeek, OpenAI, Anthropic/Claude, OpenCode, Codex,
OpenRouter, LiteLLM, and AWS Bedrock):

```bash
cp .env.example .env
# edit .env (keep ONE provider section active):
# DEEPSEEK_API_KEY=sk-your-key-here
# BROSKI_LLM__PROVIDER=deepseek
# BROSKI_LLM__MODEL=deepseek-chat
```

Broski loads `.env` automatically from the repo/config root when settings are loaded; the
key itself stays in `.env` (never in YAML). Shell variables override `.env` values, and
`BROSKI_ENV_FILE=/path/to/env` can select another file:

```bash
export DEEPSEEK_API_KEY="sk-your-key-here"
export BROSKI_LLM__PROVIDER=deepseek
export BROSKI_LLM__MODEL=deepseek-chat
# Optional budgets:
export BROSKI_LLM__MAX_CALLS_PER_ANALYSIS=8
export BROSKI_LLM__MAX_TOTAL_TOKENS_PER_ANALYSIS=20000
```

Or use `config/local.yaml` for another provider:

```yaml
llm:
  provider: litellm
  model: my-model
  base_url: http://localhost:4000/v1
  api_key_env: LITELLM_API_KEY
```

Other supported providers and `.env` templates include `openai` (`OPENAI_API_KEY`),
`openrouter` (`OPENROUTER_API_KEY`), LiteLLM/local gateways (`LITELLM_API_KEY` optional),
`claude`/`anthropic` (`uv sync --extra anthropic`, `ANTHROPIC_API_KEY`), `bedrock`
(`uv sync --extra bedrock`, AWS credentials/`BROSKI_LLM__REGION` or `AWS_REGION`), and
`codex`/`opencode` (fixed-argv CLI bridges; see
[docs/provider-swap.md](docs/provider-swap.md)). **No LLM key is required to run the
platform**: analysis, risk scoring, plans, and reports still work deterministically and
record `llm_errors`/partial LLM status.

Start the server and verify effective (non-secret) LLM config:

```bash
export BASE=http://127.0.0.1:8000
uv sync --extra dev
make migrate
make run   # in another terminal, or run in background
curl -s "$BASE/healthz"
curl -s "$BASE/api/config/llm"
```

If you enable multi-user auth (`auth.enabled: true`), create a user and add
`-H "X-API-Key: broski_..."` to every API call below, or sign in at `/login` in the
browser. In default local mode, omit that header; `X-Actor-Id` is optional and defaults to
`local-operator`.

### 2. Create the assessment project

```bash
curl -s -X POST "$BASE/api/projects" \
  -H 'Content-Type: application/json' \
  -d '{"name": "Authorized Web Assessment", "client": "Acme"}'
```

Copy the returned `id` into `PROJECT_ID`. In the UI, use the **New project** form on
`/`; creating a project opens `/projects/{$PROJECT_ID}`.

### 3. Add the authorization record

Authorization records identify the authorizer and approved targets. There are no validity
dates or method allowlist; removing the record or its required content stops active work
at policy check time. The model selects assessment methods within registered capabilities,
scope-rule restrictions, project `denied_methods`, tier approvals, and prohibited-method
policy. For a first record, `confirm` is optional; replacing requires `"confirm": true`.

```bash
curl -s -X PUT "$BASE/api/projects/$PROJECT_ID/authorization" \
  -H 'Content-Type: application/json' \
  -d '{
    "authorizer": "Jane Doe",
    "approval_reference": "ENG-2026-001",
    "authorized_targets": ["10.10.10.0/24", "app.example.com"]
  }'
```

In the UI, fill the **Authorization** form and optionally upload the signed approval
document (stored with SHA-256).

### 4. Add scope rules and project limits

Scope rules are independently enforced alongside the authorization record. Add at least
one `allow` rule; add `exclude` rules for anything off-limits. For active tools, explicitly
set ports/protocols/methods and conservative rate/concurrency limits.

```bash
curl -s -X POST "$BASE/api/projects/$PROJECT_ID/scope-rules" \
  -H 'Content-Type: application/json' \
  -d '{
    "action": "allow",
    "target_type": "cidr",
    "target_value": "10.10.10.0/24",
    "ports": [80, 443],
    "protocols": ["tcp"],
    "methods": ["http_get", "nmap", "dir_enum", "vuln_scan"],
    "max_rate_per_second": 5,
    "max_concurrency": 2,
    "confirm": true
  }'
```

Optionally cap the whole project (PATCH `/api/projects/$PROJECT_ID`):

```bash
curl -s -X PATCH "$BASE/api/projects/$PROJECT_ID" \
  -H 'Content-Type: application/json' \
  -d '{"status": "active", "restrictions": {"max_steps": 25, "max_rate_per_second": 5, "max_concurrency": 2}}'
```

List the method catalog with `curl -s "$BASE/api/methods"` and check policy decisions
before running with `POST /api/projects/$PROJECT_ID/policy/evaluate`.

### 5. Execute the assessment

**Option A — individual tool jobs.** Submit a job; passive/tier-2 methods run via the
worker, while tier-3 methods (`vuln_scan`, `nuclei`) return `pending_approval` until an
operator decides:

```bash
JOB_ID=$(curl -s -X POST "$BASE/api/projects/$PROJECT_ID/jobs" \
  -H 'Content-Type: application/json' \
  -d '{"method": "http_get", "target": "10.10.10.5", "port": 80, "protocol": "tcp"}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')

curl -s "$BASE/api/jobs/$JOB_ID"
```

For an approval-gated job, list pending approvals, approve (or deny), then inspect the
job/evidence:

```bash
curl -s "$BASE/api/approvals?project_id=$PROJECT_ID&status=pending"
curl -s -X POST "$BASE/api/approvals/<approval-id>/approve" \
  -H 'Content-Type: application/json' -d '{"reason": "Authorized for this window"}'
# or deny: POST /api/approvals/<approval-id>/deny
```

In the UI, use the **Submit live tool job** form and the **Approvals** table under
**Jobs and approvals**.

**Option B — bounded recon loop.** Runs scope-authorized candidate actions, persists each
step, pauses if an approval is needed, and supports background execution and cancellation:

```bash
curl -s -X POST "$BASE/api/projects/$PROJECT_ID/loops/recon" \
  -H 'Content-Type: application/json' \
  -d '{"max_iterations": 3, "background": true}'
curl -s "$BASE/api/projects/$PROJECT_ID/loops"
# approve the pending job if paused, then:
curl -s -X POST "$BASE/api/loops/<loop-run-id>/resume"
# or cancel: POST /api/loops/<loop-run-id>/cancel
```

**Option C — master assessment plan.** Plans select from the allowlisted task catalog,
run analysis tasks/DAG dependencies, optionally include a recon loop, and generate a draft
report. Active plans (`allow_recon_loop: true`) require valid authorization + scope at
preflight; passive analysis/report plans can run on stored data without active execution.

```bash
curl -s -X POST "$BASE/api/projects/$PROJECT_ID/plans" \
  -H 'Content-Type: application/json' \
  -d '{
    "objective": "Assess imported findings, validate evidence, prioritize risk, and draft a report",
    "max_tasks": 5,
    "allow_recon_loop": false,
    "background": true
  }'
```

Read the plan via `GET /api/plans/$PLAN_ID`, checkpoints via
`GET /api/plans/$PLAN_ID/checkpoints`, and progress in the **Assessment plans** section of
the project page or at `/plans/$PLAN_ID`. If the plan pauses for approval or evidence
review (`review_required`), resolve the approval/review and call `POST
/api/plans/$PLAN_ID/resume`; cancel with `POST /api/plans/$PLAN_ID/cancel`. Terminal plans
can be archived with `POST /api/plans/$PLAN_ID/archive`.

> If `worker.inline` is false, run `uv run broski --worker` in a separate process. The
> worker claims queued plans, then loops, then jobs.

### 6. Ingest scanner output and analyze findings (optional)

If you have CSV/JSON scanner output, ingest it (raw report and per-record proof evidence
are stored with SHA-256) and let the specialist agents analyze it:

```bash
curl -s -X POST "$BASE/api/projects/$PROJECT_ID/ingest" \
  -F 'file=@scanner-report.csv'
curl -s -X POST "$BASE/api/projects/$PROJECT_ID/analyze"
curl -s "$BASE/api/projects/$PROJECT_ID/findings"
```

Review/validate findings and evidence from the UI forms or:

```bash
curl -s -X POST "$BASE/api/findings/<finding-id>/validation" \
  -H 'Content-Type: application/json' \
  -d '{"validation_status": "verified", "note": "Confirmed by operator"}'
curl -s -X POST "$BASE/api/evidence/<evidence-id>/validation" \
  -H 'Content-Type: application/json' \
  -d '{"validation_status": "verified", "note": "Hash and source checked"}'
```

### 7. Generate, approve, publish, and export the report

```bash
curl -s -X POST "$BASE/api/projects/$PROJECT_ID/reports" \
  -H 'Content-Type: application/json' \
  -d '{"report_type": "technical"}'
```

Open `/reports/<report-id>` in the UI (or use API) to review it. Reports are draft-only
until explicit approval, and publishing requires confirmation plus acknowledgement if
flagged (`unverified`/`needs_review`) findings remain:

```bash
curl -s -X POST "$BASE/api/reports/<report-id>/approve" \
  -H 'Content-Type: application/json' -d '{"confirm": true, "note": "Reviewed"}'
curl -s -X POST "$BASE/api/reports/<report-id>/publish" \
  -H 'Content-Type: application/json' \
  -d '{"confirm": true, "acknowledge_unverified": true}'
curl -s -o report.pdf "$BASE/api/reports/<report-id>/export?format=pdf"
# formats: markdown | html | pdf
```

### 8. Verify and monitor

- Project dashboard `/projects/$PROJECT_ID` shows assets/services, jobs/approvals,
  loops/plans, findings/evidence, risk chart, reports, and audit log, with live summary
  polling while work is active.
- Audit log: `GET /api/projects/$PROJECT_ID/audit` (append-only; denial and approval
  decisions included).
- Summary/live state: `GET /api/projects/$PROJECT_ID/summary`.
- Evidence artifacts live under `data/artifacts/` with SHA-256 recorded in the DB.
- Stop/cancel active work with the loop/plan cancel endpoints; authorization removal or
  scope changes are enforced by policy/preflight (active plans stop with
  `plan_authorization_invalid`/`plan_scope_invalid`).

## Configuration

Defaults live in `config/default.yaml`. Create `config/local.yaml` (gitignored) for local
overrides, or use environment variables with prefix `BROSKI_` and `__` nesting, e.g.
`BROSKI_APP__PORT=9000`, `BROSKI_LLM__PROVIDER=claude`,
`BROSKI_APP__DATABASE_URL=postgresql+psycopg://...` (nested keys are lowercased).

Key defaults:

- `app`: `host=127.0.0.1`, `port=8000`, `data_dir=data`, `database_url=null`,
  `log_level=INFO`.
- `llm`: `provider=deepseek`, `model=deepseek-chat`,
  `base_url=https://api.deepseek.com/v1`, `api_key_env=DEEPSEEK_API_KEY`,
  `max_tokens=4096`, `timeout_seconds=30`, `max_calls_per_analysis=8`,
  `max_total_tokens_per_analysis=20000`, `command=null`.
- `scope`: `require_structured_authorization=true`,
  `allow_authorization_document_upload=true`.
- `tools`: binary paths, optional expected version pins, timeouts/output/body caps,
  redirect/dir limits, rate/concurrency settings, safe wordlist/template dirs; specific
  keys for `katana`, `nuclei`, `ffuf`, `httpx`, `naabu`, `subfinder`, `whatweb`, `amass`,
  `feroxbuster`, `gobuster`, `wpscan`, `nikto`, `nmap`.
- `worker`: `inline=true`, `poll_interval_seconds=0.5`, `lease_seconds=60`,
  `heartbeat_interval_seconds=5`.
- `skills`: `dir=skills`, `enabled=null` (all valid skills; set a list to allowlist IDs).
- `plans`: `max_concurrent_tasks=2`, `max_cycles=4`, `max_replans=2`,
  `max_runtime_minutes=30`, `max_task_retries=1`, `require_evidence_validation=true`.
- `auth`: `enabled=false`, `cookie_name=broski_api_key`, `cookie_secure=false`,
  `sso_header=null`.

LLM providers (`docs/provider-swap.md`):

| `llm.provider` | Implementation | Notes |
|---|---|---|
| `deepseek` | OpenAI-compatible HTTP | Default; `DEEPSEEK_API_KEY`; default base `https://api.deepseek.com/v1` |
| `openai` | OpenAI-compatible HTTP | `OPENAI_API_KEY`; default base `https://api.openai.com/v1` |
| `openrouter` | OpenAI-compatible HTTP | `OPENROUTER_API_KEY`; default base `https://openrouter.ai/api/v1` |
| `litellm` | OpenAI-compatible HTTP | Default base `http://localhost:4000/v1`, `LITELLM_API_KEY` optional |
| `claude` / `anthropic` | Anthropic SDK | Requires `uv sync --extra anthropic` and `ANTHROPIC_API_KEY` |
| `bedrock` | AWS Bedrock Converse API | Requires `uv sync --extra bedrock`; model ID + AWS region/credentials (`BROSKI_LLM__REGION` or `AWS_REGION`) |
| `codex` | CLI bridge | Fixed argv (default `["codex","exec"]`), prompt via stdin |
| `opencode` | CLI bridge or OpenAI-compatible HTTP | CLI (`["opencode","run"]`) by default; a custom `base_url` (e.g. `https://opencode.ai/inference/go/v1`) uses HTTP with automatic `x-opencode-session`/User-Agent headers |

Per-analysis call/token budgets are enforced by `BudgetedProvider`; budget exhaustion or
provider errors yield deterministic fallback and recorded `llm_errors`. Inspect effective
non-secret settings at `GET /api/config/llm` (keys are never returned; only
`api_key_present`).

## Authentication, RBAC, and ACLs

Authentication is **off by default** (`auth.enabled: false`) for local single-operator
mode, where `X-Actor-Id` (default `local-operator`) identifies the actor and all projects
are accessible. When auth is enabled, `X-Actor-Id` is ignored and audit uses the
authenticated username.

Enable multi-user mode in `config/local.yaml`:

```yaml
auth:
  enabled: true
  cookie_name: "broski_api_key"
  cookie_secure: false   # true behind HTTPS
  sso_header: null       # e.g. "X-Remote-User" behind trusted SSO proxy
```

Create users:

```bash
uv run broski --create-user alice --role admin
uv run broski --create-user bob --role operator
uv run broski --create-user carol --role viewer
```

Each prints an API key once (`broski_...`); only its SHA-256 hash and a short prefix are
stored.

- **API clients:** send `X-API-Key: broski_...`.
- **Browser:** sign in at `/login` with an API key; sets an HttpOnly SameSite=Lax cookie;
  `/logout` clears it. Invalid/inactive keys return 401.
- **Global roles:** `viewer` is read-only; `operator` can mutate accessible projects/run
  assessments; `admin` also manages users (`/api/users`), rotates keys, cannot be locked
  out (last active admin cannot be demoted/deactivated).
- **Per-project ACLs:** non-admin users only see/access projects where they are a member.
  Project creators are auto-added as project `operator`. Project member roles:
  `operator` (read/write) and `viewer` (read-only); effective access is the minimum of
  global and project roles. Global admins access all projects. Non-members receive
  `403 project_forbidden` on API or 403 HTML; project lists, `/api/audit`, and
  `/api/approvals` filter to accessible projects.
- **Member management:** project **Members** UI section or
  `GET/POST /api/projects/{id}/members`, `PATCH/DELETE /api/projects/{id}/members/{id}`;
  audits `project.member_added/updated/removed`.
- **Admin API:** `GET/POST /api/users`, `GET/PATCH /api/users/{id}`,
  `POST /api/users/{id}/rotate-key`; response bodies never expose key hashes; `api_key`
  is returned only on creation/rotation.
- **Reverse-proxy SSO header:** set `auth.sso_header` (e.g. `X-Remote-User`) and
  pre-create matching local users. Middleware maps an active matching user to their role;
  unknown/inactive identities are rejected. This is trusted-header auth, not a native
  OIDC client flow: enable it only behind a TLS authenticating proxy that sets/overwrites
  the header and firewall the app port. API keys/cookies still work when the header is
  absent.

See [docs/deployment.md](docs/deployment.md) for nginx TLS, proxy header, and PostgreSQL
examples.

## Assessment workflow

1. **Create a project** and fill in an **authorization record** (authorizer, approval
   reference, authorized targets) plus confirmed **scope rules**. Assessment methods are
   selected dynamically within registered capabilities and policy constraints.
2. **Run active tools** via **Jobs** (or let a recon loop/plan submit them). Approved
   methods run synchronously/worker; approval-gated methods pause for operator decision.
3. **Ingest scanner reports** (CSV/JSON) or live findings; analysis agents enrich findings
   with deterministic scoring and optional LLM rationale.
4. **Review** findings/evidence validation, run optional **recon loop** / **assessment
   plan**, inspect loops/plans and audit log.
5. **Generate a report** (five report types), review it, approve (confirmed), publish
   (confirmed + unverified acknowledgement when flagged), and export Markdown/HTML/PDF.

Loop/plan stop reasons include approval pauses, budget/limit exhaustion, no candidates,
missing authorization/scope, cancellations, and errors; each is persisted and audited.

## Master orchestrator controls

Implemented master-loop controls (P0–P2):

- **Preflight (`preflight`):** snapshot at plan creation of authorization presence,
  authorized targets, scope-permitted methods, scope rule counts, issues, passive-only/
  active-required flags. Passive analysis/report plans can proceed without active scope;
  any plan allowing `recon_loop` fails closed with 422 `plan_preflight_failed` and audited
  `plan.preflight_failed` unless an authorization record and an allow scope rule exist.
  Gateway still rechecks every active execution.
- **Decision objects (`last_decision`, `decision_history`):** outcomes `complete`,
  `replan`, `await_approval`, `await_review`, `blocked`, `failed`, `cancelled`; mapped
  workflow `action` (`COMPLETE`, `REPLAN`, `REVIEW`, `STOP`, `FAIL`, `CANCEL`), reason,
  decided time, cycle/replan counts, limits, observation counts, gaps, report flags,
  warnings, and added task IDs. Audited `plan.decided`; decision history keeps the last
  20 entries.
- **Agent registry/dispatcher:** `agents/registry.py` registers task types with
  `agent_id`, capability metadata (`execution_class`, `approval_policy`,
  `requires_operator_approval`), parameter schema, availability, and agent factories.
  `/api/plan-task-types` is generated from the registry; plan task dispatch resolves
  handlers through the registry and fails closed (non-retryable) for unavailable agents.
  `agents/results.py` defines the validated `TaskResult` schema; invalid task results
  become non-retryable failures with `invalid_task_result` errors.
- **Runtime authorization revalidation:** active plans (allowing `recon_loop` or
  containing active tasks) re-check authorization presence and allow scope at cycle
  start and before completion/replanning. Removed authorization or removed scope stops
  the plan (`plan_authorization_invalid` / `plan_scope_invalid`, audited
  `plan.runtime_preflight_failed`, decision action `STOP`).
- **Evidence review gate (`plans.require_evidence_validation`, default true):** if
  validation gaps (`untriaged_findings`, `unvalidated_findings`, `unassessed_findings`)
  remain after replanning capacity is exhausted, the plan pauses
  (`awaiting_approval`/`review_required`, outcome `await_review`, action `REVIEW`) instead
  of completing. Resuming acknowledges the review (`review_acknowledged`, audit
  `plan.review_acknowledged`), then completion records the unresolved/acknowledged
  warnings. Plan detail explains the review pause and keeps Resume available.
- **Observation/correlation:** deterministic gaps after tasks finish:
  `untriaged_findings`, `unvalidated_findings`, `unassessed_findings`, `missing_recon`
  (active allowed with empty inventory), `missing_report`.
- **Bounded replanning:** when gaps exist and limits allow, follow-up tasks are proposed
  by the LLM planner (validated/deduplicated, scope-preserving) or deterministic
  fallback, appended as pending with dependencies on completed tasks and provenance in
  task `input_summary` (`replan_cycle`, `replan_mode`, `reason`), and audited
  `plan.replanned`. Completed tasks are never mutated and scope cannot expand.
- **Limits:** `max_tasks` (1-12), `max_cycles` (default 4), `max_replans` (default 2),
  `max_runtime_minutes` (default 30, deadline), `max_task_retries` (default 1),
  `require_evidence_validation` (default true), concurrency caps, LLM call/token budgets.
  Exceeding cycle/deadline/auth limits blocks with an explicit decision; exhausted
  replan/task limits either pause for evidence review or complete with explicit warnings.
- **Task approval semantics:** `/api/plan-task-types` exposes `execution_class`
  (`passive`/`active`), `approval_policy`, and `requires_operator_approval`.
  `analysis_*`/`report_generate` are passive/none; `recon_loop` is
  active/`gateway_per_action`. Operator approval occurs only at the tool gateway per
  approval-gated job; the LLM/plan never self-approves or publishes.
- **Retries/failure rules:** failed tasks retry while `attempt_count <= max_task_retries`
  and cancellation was not requested; retries reset task to pending, preserve provenance,
  increment `attempt_count`, and audit `plan.task_retry_scheduled`. Non-retryable results
  (approval denial/cancel, blocked/cancelled loop outcomes, scope/budget stops) are not
  retried. Exhaustion fails the plan (`task_failed`) and skips pending dependents.
- **Cancellation/worker guarantees:** cancel during observation/replanning is honored;
  plan lease/heartbeat wraps full execution (including observation/replan) with
  expired-lease recovery. Plan detail displays preflight, cycles/replans/retries,
  deadline, approval-policy note, attempts, last decision, report status, and history.
- **Lifecycle/finalization/archive:** plans carry `workflow_version` (currently `1`),
  `finalized_at` set on terminal status, and optional `archived_at`/`archived_by`.
  `plan_checkpoints` persists workflow snapshots at `preflight`, `cycle_started`,
  `decision`, `cycle_finalized`/`finalized`, and `archived` nodes; fetched via
  `GET /api/plans/{id}/checkpoints` and shown on the plan page. `POST
  /api/plans/{id}/archive` (or plan UI **Archive plan**, terminal plans only) archives and
  audits `plan.archived` with report counts/final report ID (idempotent).
- **Approval metadata:** approval records now include optional `action` (submitted tool
  method), `requesting_agent` (actor), and `task_id` fields in DB/API/snapshots/audit;
  `task_id` remains available for future plan-task approval linkage.

## Data, evidence, and audit

- SQLAlchemy 2 models/tables: `users`, `project_members`, `projects`,
  `authorization_records`, `scope_rules`, `audit_events`, `jobs`, `approval_requests`,
  `evidence`, `assets`, `services`, `findings`, `risk_assessments`, `agent_runs`,
  `reports`, `loop_runs`, `loop_steps`, `assessment_plans`, `plan_tasks`,
  `plan_checkpoints`, `recon_endpoints`, `recon_coverage`, `recon_leads`.
- 20 Alembic migrations in `alembic/versions/` (SQLite/PostgreSQL dialector branch for
  audit triggers; latest revision `d92fd6799dc5`).
- Evidence files are stored relative to `data/` (`artifacts/...`) with SHA-256 recorded in
  DB; report/authorization downloads and exports are served through API/UI routes.
- Audit events are append-only at the ORM layer (`before_update`/`before_delete` raise) and
  at the database layer: SQLite `BEFORE UPDATE`/`DELETE` triggers and PostgreSQL
  `audit_events_no_write` trigger (created by `init_db` and migration
  `postgres_audit_001`).

## API and UI reference

API root `/api`; interactive schema at `/docs`, health at `/healthz`. Major groups:

- **Projects/scope/members:** `GET/POST /api/projects`, `GET/PATCH/DELETE
  /api/projects/{id}`, `PUT /api/projects/{id}/authorization`, `POST
  /api/projects/{id}/authorization/document`, `POST/PUT/DELETE
  /api/projects/{id}/scope-rules...`, `POST /api/projects/{id}/policy/evaluate`,
  `GET/POST /api/projects/{id}/members`, `PATCH/DELETE .../{member_id}`, `GET
  /api/projects/{id}/summary`.
- **Catalog/config:** `GET /api/methods`, `/api/skills`, `/api/plan-task-types`,
  `/api/config/llm`.
- **Jobs/inventory/approvals:** `POST/GET /api/projects/{id}/jobs`, `GET /api/jobs/{id}`,
  `GET /api/approvals`, `POST /api/approvals/{id}/approve|deny`, `GET
  /api/projects/{id}/assets|services|evidence`.
- **Ingestion/analysis/findings:** `POST /api/projects/{id}/ingest|analyze`,
  `GET /api/projects/{id}/findings`, `GET /api/findings/{id}`, validation endpoints,
  `GET /api/projects/{id}/risk-assessments|agent-runs`.
- **Recon/loops/plans:** `POST /api/projects/{id}/recon/analyze`, `POST
  /api/projects/{id}/recon/run`, `GET /api/projects/{id}/recon`,
  `/recon/endpoints`, `/recon/coverage`, `/recon/leads`, `POST
  /api/projects/{id}/loops/recon`, `GET /api/projects/{id}/loops`, `GET /api/loops/{id}`,
  `POST /api/loops/{id}/resume|cancel`, `POST/GET /api/projects/{id}/plans`, `GET
  /api/plans/{id}`, `POST /api/plans/{id}/resume|cancel|archive`, `GET
  /api/plans/{id}/checkpoints`.
- **Reports:** `POST/GET /api/projects/{id}/reports`, `GET /api/reports/{id}`,
  `POST /api/reports/{id}/approve|publish`, `GET
  /api/reports/{id}/export?format=markdown|html|pdf`.
- **Audit/users:** `GET /api/projects/{id}/audit`, `GET /api/audit`, `GET/POST
  /api/users`, `GET/PATCH /api/users/{id}`, `POST /api/users/{id}/rotate-key`.
- **Web pages/routes:** projects `/`, global collections `/findings`, `/assets`,
  `/evidence`, `/jobs`, `/plans`, `/loops`, `/reports`, `/audit`, project detail
  `/projects/{id}`, loop detail `/loops/{id}`, plan detail `/plans/{id}`, report detail
  `/reports/{id}`, skills `/skills`, login `/login`, logout `/logout`; `/ui/...` form
  handlers mirror project, authorization, scope, members, ingest, jobs, approvals,
  validation, loops, plans, and reports.

## Testing and verification

```bash
uv run pytest          # 268 passed, 8 postgres tests skipped (48 test files)
uv run ruff check .    # lint (line length 100, py311, strict rules)
uv run mypy            # strict type check of src (115 source files)
make check             # lint + typecheck + pytest
make postgres-up && make test-postgres   # optional PostgreSQL integration suite
```

Test coverage spans API/UI/security policy/scope/external adapter contracts/agent
fallback/report workflow/loop persistence/plan DAG+leases+retries+replans/ACL/SSO/auth,
plus exploitation copilot/auto execution against live lab HTTP/AJP servers, PoC
rollback, scope-drift/expiry/single-use gates, and mode switching.
External tool tests use fake binaries; real Nuclei v3.8.0 and ffuf 2.1.0-dev were validated
manually against loopback lab targets. Fresh `alembic upgrade head` verified on SQLite. Live PostgreSQL 18 integration tests
(`make test-postgres`, 8 passed) cover migrations/triggers, claims/leases, budget
reservation races, message claiming, and idempotent send races.
`docs/acceptance.md` maps results to intent criteria (note: some older historical notes in
that file may predate later phases; the test/feature lists here reflect the current code).

## Deployment

- **Default/local:** SQLite `data/broski.db`, artifacts under `data/artifacts`, loopback
  bind; `auth.enabled=false` local-operator mode.
- **PostgreSQL:** `uv sync --extra postgres`, set
  `BROSKI_APP__DATABASE_URL=postgresql+psycopg://...`, run `uv run alembic upgrade head`;
  PostgreSQL audit triggers are installed by migration `postgres_audit_001` and startup
  `init_db`. Runtime validation against a live PostgreSQL server was not possible in this
  environment.
- **TLS/SSO:** terminate TLS at a reverse proxy, set `auth.cookie_secure: true`, bind app
  to loopback/private network, and optionally enable `auth.sso_header` with strict proxy
  header overwrite/firewalling. Full nginx example and security notes in
  [docs/deployment.md](docs/deployment.md).
- **Worker:** single worker recommended with DB-backed queue; standalone
  `uv run broski --worker` with `worker.inline: false`. External queue brokers and
  S3/object storage are not implemented; local artifacts need a durable mounted volume.

## Project structure

```text
src/broski/
  api/          FastAPI app factory, routes, schemas, dependencies, auth middleware
  web/          Server-rendered routes, Jinja templates, app.css, app.js
  agents/       Base runtime, orchestrator, master plans, recon loop, specialist
                agents, agent registry, task result schema, skills, prompts,
                LLM providers + budget wrapper
  domain/       Projects, scope, policy, jobs, evidence, inventory, findings, risk,
                ingestion, reports, loops, plans, users, ACL, summary, PDF
  tools/        Gateway, runner, HTTP client, worker, fixed-argv adapters
  db/           SQLAlchemy models, session/engine helpers, audit triggers
  core/         Config, logging, errors
alembic/        Database migrations
config/         default.yaml (local.yaml is gitignored)
skills/         Declarative recon, research, analysis, and loop skill packs
nuclei-templates/      Configured Nuclei template directory (safe/ starter pack)
wordlists/      Safe fixed ffuf wordlist
scripts/        Optional demo seeder
docs/           Deployment, provider swap, acceptance, design notes
tests/          Pytest suite
```

## Documentation

- [tmp/intent.md](tmp/intent.md) — product intent and success criteria.
- [tmp/plan.md](tmp/plan.md) — implementation plan/history.
- [docs/deployment.md](docs/deployment.md) — PostgreSQL, TLS/nginx, SSO header, ACLs.
- [docs/provider-swap.md](docs/provider-swap.md) — provider configuration and budgets.
- [docs/acceptance.md](docs/acceptance.md) — acceptance mapping and verification notes.
- [docs/agent-workflows.md](docs/agent-workflows.md) — Mermaid diagrams of agent loops,
  orchestration flows, and data passed between agents.
- [docs/agent-centric-design.md](docs/agent-centric-design.md) — agent-centric contracts,
  runtime/capability/supervisor/campaign implementation notes, provenance, and verification.
- [docs/knowledge-graph-gate.md](docs/knowledge-graph-gate.md) — gated criteria for the
  future read-only knowledge-graph capability milestone.
- [docs/future-multi-user.md](docs/future-multi-user.md) — earlier multi-user design
  notes (some items since implemented: auth/RBAC/ACLs, PostgreSQL triggers).
- [skills/README.md](skills/README.md) — skill manifest format and adding packs.
- [nuclei-templates/README.md](nuclei-templates/README.md) — Nuclei template directory and
  per-job filter usage.
- [wordlists/README.md](wordlists/README.md) — safe ffuf wordlist notes.

## Known limitations

- **Queue/storage:** DB-backed worker queue only; no Redis/Celery/external broker, no
  S3/object storage abstraction, no containerized scanner sandboxing.
- **Auth:** reverse-proxy SSO header and API-key login only; no native OIDC/OAuth client
  flow, no password reset, no per-action separation-of-duties beyond global/project roles
  (e.g., requester self-approval is not blocked server-side).
- **Database:** SQLite remains the default local database; PostgreSQL is the canonical
  runtime DB for agent concurrency and is exercised by marked live integration tests
  (`make test-postgres`). Local SQLite databases originally created via `create_all` may
  need Alembic stamping; use migrations for managed upgrades.
- **External binaries:** Katana, naabu, subfinder, and ProjectDiscovery httpx are
  contract-tested with fake binaries but not live-validated here; ensure binary versions
  match your environment and expected version pins.
- **Exploitation:** payloads are fixed non-destructive catalog PoCs (httpd path traversal
  read, Tomcat PUT upload+rollback, Ghostcat AJP read) or operator-defined custom HTTP
  requests; no shell/arbitrary code execution on the worker host and no post-exploitation
  (persistence/privesc/pivot) is supported. Custom payloads are operator-initiated and
  still require an authorized, in-scope, confirmed target with approval (copilot) / TTL /
  budgets / audit; requester self-approval is flagged but not blocked.
- **Artifacts:** evidence/authorization documents are local files under `data/`; back up
  DB and artifacts together.
- **Orchestrator internals:** legacy workflow orchestration remains in `agents/master.py`
  with registry/result/checkpoint services extracted; the opt-in agent runtime lives in
  `agents/runtime.py`/`capability_*` modules. No separate node-package split or LangGraph
  adapter; per-task hard timeout/cooperative cancellation for synchronous Python agent
  threads is not implemented.
- **Knowledge graph:** `entity_links` + derived `provenance_graph` provide a read-only
  provenance graph today; the full knowledge-graph/query capability is deferred behind
  `docs/knowledge-graph-gate.md`.
- **Approvals:** approval records carry action/requesting-agent/task-id fields, but
  plan-task approval linkage (`task_id`) and a scope-change approval workflow are not
  wired yet.
- **Reports:** draft-only until explicit operator approval; unverified findings require
  acknowledgement at publish; PDF renderer is dependency-free/minimal (not a full layout
  engine).
- **Blog publishing:** draft exists locally; no external publishing workflow.
