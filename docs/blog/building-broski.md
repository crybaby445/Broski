# Building Broski AI: an authorized assessment console that refuses to cut corners

*Draft — not yet published.*

Most "AI pentest" demos start with an agent and add guardrails when something goes wrong.
Broski links took the opposite route: deterministic scope and authorization enforcement
first, an append-only audit trail, approval gates on active actions, hashed evidence, and
only then a bounded agent layer on top.

## Why guardrails before autonomy

An autonomous security tool has to answer one question at every step: **is this action
authorized right now?** Broski AI answers that in one gateway path, evaluated twice — at
job submission and again immediately before execution. The model can suggest a next step,
but it cannot widen scope, change targets, bypass approvals, or write outside a fixed
argument vector.

Key properties:

- Projects hold an authorization record (authorized targets, allowed methods) and
  confirmed allow/exclude scope rules with ports, protocols, rate, and concurrency caps.
- Tools are declared in a deterministic catalog with risk tiers. Tier 2/3 actions pause
  for an operator approval in reviewable jobs and plans.
- Every artifact is stored under `data/artifacts` with a SHA-256 digest; audit events are
  append-only in both the ORM and SQLite triggers.
- LLM usage is optional and budgeted. Missing keys, exhausted budgets, or malformed
  responses fall back to deterministic pipelines and record the errors.

## The build, in public phases

The implementation moved in small, verified phases:

1. **Core domain and web/API foundation** — projects, authorization, scope, policy,
   append-only audit, server-rendered UI.
2. **Execution gateway and worker** — job queue, approvals, evidence, adapters, worker
   priority ordering.
3. **Analysis pipeline** — CSV/JSON report ingestion, finding deduplication and
   conflict tracking, LLM-assisted triage with deterministic fallback, risk scoring,
   findings and evidence validation.
4. **Reporting** — technical, executive, attack surface, risk, and remediation reports
   with approval/publish gates and Markdown/HTML export.
5. **Hardening and security regression** — resource limits, injection regression tests,
   isolated worker setup, audit triggers.
6. **Persistent recon loops** — resumable loops that pause at approvals and continue
   with auditability.
7. **Skill framework** — declarative manifests and instructions for bounded subagents.
8. **External tools** — Katana and Nuclei adapters, safe Nuclei template allowlist, and
   live loopback validation.
9. **Master assessment plans** — objective-driven task graphs with typed task catalog and
   deterministic fallback planning.
10. **Parallel DAG execution** — dependency-aware scheduling with concurrency caps and
    validation of planner output.
11. **Plan hardening** — worker leases, heartbeats, lease recovery, auto-resume after
    approval, mid-run cancellation, and PDF export.
12. **Additional adapters** — ffuf, httpx, naabu, and subfinder behind the same fixed-argv
    contract, with the ffuf base64 `FUZZ` compatibility fix discovered through a real
    loopback test.
13. **Operator experience** — scheduled assessments, priority charts, client-side filters,
    live status polling, and a demo seed script.

Each phase ended with the same gate: tests, lint, type check, fresh database migration
verification, and a running server check.

## What the agent can and cannot do

The master orchestrator plans tasks such as recon analysis, vulnerability triage,
evidence validation, risk analysis, optional recon loops, and draft report generation.
It never approves or publishes a report. Tools run through fixed argv with no shell and
no caller-supplied wordlists or template paths. Scope checks and authorization checks
remain deterministic even when an LLM writes the plan.

## Try it locally

```bash
make install
make migrate
make seed-demo
uv run broski
```

Then open `http://127.0.0.1:8000`. For a dedicated worker deployment, set the app to
non-inline mode and run `uv run broski --worker`.

Broski AI is for authorized security testing and lab environments only. The next steps
on the roadmap are account isolation/multi-user deployment and live validation of the
remaining external binaries in the lab.

*Draft source: local build logs from 2026-12-27 (Phases 1–13).*
