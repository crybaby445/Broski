# Knowledge Graph Capability Gate

Status: **deferred / gated** — not implemented as a queryable agent capability yet.

## What exists now

- `entity_links` stores typed provenance links (`from_type/id`, `relation`, `to_type/id`,
  source session, evidence IDs, confidence, details).
- Runtime and specialist/capability runners emit provenance links for actions, sessions,
  messages, delegation, and handoffs.
- `domain/agent_trace.py::provenance_graph()` derives a **read-only** coordination/evidence
  graph on demand from sessions, actions, messages, entity links, and result references
  (links include evidence, findings, research items, validation records, reports, jobs,
  assets/services). No graph database is used; all data stays in the relational DB.
- `/campaigns/{id}` renders the derived graph view with clickable entity links.

## Gate criteria for the future KB/query capability

Before implementing a graph-powered capability (for example a read-only
`query_knowledge_graph` tool or graph-assisted replanning), all of the following must be
demonstrated:

1. **Real query need:** concrete operator/agent questions that SQL joins/recursive CTEs on
   `entity_links` + domain tables cannot answer acceptably (documented queries and
   latency on a representative dataset).
2. **Access control:** every graph query is project/campaign/run scoped and ACL-filtered;
   agents cannot cross project/scope boundaries or read hidden evidence.
3. **Audit:** every graph query, result summary, and agent consumption is audited (actor,
   session, query shape, returned entity IDs, scope filters).
4. **Prompt-injection safety:** graph responses to agents are structured metadata/summaries
   with untrusted text bounded/sanitized; stored evidence text never becomes instructions.
5. **Evidence integrity:** graph nodes reference evidence IDs/SHA-256 hashes; no graph
   mutation can alter evidence, findings, validation, or audit state.
6. **Boundedness:** query limits, depth/node caps, budgets, and deterministic fallback when
   graph storage/query is unavailable.
7. **Storage decision:** adopt a dedicated graph database only if relational recursive CTE
   queries fail the performance/usability threshold; otherwise keep relational projection.

## Explicit non-goals until the gate is passed

- No agent-writable graph edges/semantic memory.
- No graph as a policy/authorization source of truth.
- No cross-campaign/global knowledge sharing without ACL design.
- No automatic graph-based replanning or new tool capabilities.
