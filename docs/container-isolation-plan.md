# Containerization and Isolation Plan

Status: Proposed (2026-12-29)

## Goal

Split Broski into a small number of clear security zones so that target-facing tools, online intel/web research, and the trusted control plane are isolated without rewriting the application.

## Proposed Containers

Base Docker Compose stack: **5 long-running containers**. `api`, `worker`, `tool-runner`, and `web-research` can use the same Broski codebase image with different entrypoints where practical; `postgres` uses the official PostgreSQL image.

| Container | Responsibility | DB access | Secrets | Target network access | Internet access |
|---|---|---:|---:|---:|---:|
| `api` | UI/API, policy engine, approvals, audit, evidence metadata, control plane, report APIs | Yes | LLM/API keys, DB credentials | No | Approved egress only |
| `worker` | Queue/plan execution, orchestrates agents, calls `tool-runner` and `web-research` | Yes | LLM key, DB credentials | No | Approved LLM egress only |
| `tool-runner` | Runs target-facing tools (`nmap`, `nikto`, `ffuf`, etc.) from authorized job specs | No | No | Per-job authorized targets only | No |
| `web-research` | Queries NVD, OSV, CISA KEV, and approved web sources; returns structured citations/text | No | Only fetch/NVD key if required | No | Allowlisted sites only |
| `postgres` | Persistent Broski database | Yes | DB credentials only | No | No |

Optional future additions:

- `egress-proxy` for explicit per-container network allowlists.
- Ephemeral `tool-runner` container per scan job for stronger isolation.

## Execution Flow

1. `api` / `worker` choose a task and send a job spec to `tool-runner`:
   - target, port, protocol, scope, method, limits, job ID.
2. `tool-runner` executes only that tool in a locked-down environment:
   - non-root user
   - read-only filesystem
   - temporary workspace only
   - CPU / memory / time / PID limits
   - no database credentials, no LLM keys, no Docker socket
   - results uploaded back to the control plane; workspace/container discarded
3. Research asks `web-research` for product/version intel:
   - `web-research` fetches only NVD / OSV / CISA KEV / vendor pages
   - returns structured text, URLs, and timestamps
   - `worker` / `api` performs LLM reasoning and verification with the LLM key
   - fetched page content is treated as untrusted data, never as instructions
4. `api` / `worker` remain the only components that change policy, approvals, audit, reports, and database state.

## Why This Improves Isolation

- A malicious web page attempting prompt injection cannot execute tools, access the database, or read secrets; it only yields text inside `web-research`.
- A compromised scanner cannot read the database, steal API keys, or reach unrelated containers.
- `web-research` and `tool-runner` are separated because one needs internet access and the other needs target access; neither gets both.
- `postgres` is reachable only from `api` / `worker`, never from sandbox containers.
- Each job can be resource-limited and discarded, preventing a bad scan from affecting the host or later assessments.

## Rollout Order

1. **Stage 1:** package current app + worker + PostgreSQL with Compose.
2. **Stage 2:** extract `web-research` service for NVD/OSV/KEV and approved web fetches.
3. **Stage 3:** move tool execution from the in-process gateway into `tool-runner`.
4. **Stage 4:** add per-job disposable tool containers and an egress proxy if stronger isolation is needed.

This keeps the main codebase intact while introducing clear security boundaries.

## Implementation Progress

- **Stage 1 started:** added multi-stage `Dockerfile` (`python:3.13-slim-bookworm`, non-root `broski` user) and `docker-compose.yml` for `api`, `worker`, and `postgres`.
- Compose uses an internal `backend` network for PostgreSQL and an `egress` network for API/worker; API/worker run read-only with tmpfs `/tmp` and `no-new-privileges`.
- `tool-runner` and `web-research` containers remain the next stages.

- **Stage 3 complete:** `tool-runner` container built on Kali with scanners, isolated on `tools` network; control-plane gateway sends token-authenticated job specs with frozen policy snapshots and persists returned evidence. Smoke test: `http_get` job queued → worker → tool-runner `/execute` → succeeded with evidence stored.
- **Stage 4 next:** per-job disposable tool containers and explicit egress proxy/allowlist policy.
