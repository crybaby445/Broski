# Agent Loops and Workflows

This document diagrams the agent topology, orchestration loops, and data passed between
agents in Broski AI.

Important communication rule: agents do not call each other directly. They share a
SQLAlchemy `session`/domain services (`AgentContext`) and persist state in the database
(`assets`, `services`, `evidence`, `findings`, `research_items`, `validation_records`,
`recon_*`, `plan_tasks`, etc.). Each agent returns an `output_summary` dict which the
orchestrator/suite/plan runner stores in `agent_runs`, task results, and audit events.
LLM calls receive compact JSON snapshots, never raw database access.

## 1. Overall agent & data topology

```mermaid
flowchart TD
    OP["Operator / API / Web UI"] --> PROJ["Project<br/>authorization, scope rules, restrictions"]
    OP --> PLAN["Create assessment plan"]
    OP --> INGEST["Ingest CSV/JSON"]
    OP --> LOOPREQ["Run recon loop"]
    OP --> EXPL["Exploitation requests / sweep"]
    OP --> APPROVE["Approve / deny / resume"]
    OP --> REP["Approve / publish reports"]

    PROJ --> POLICY["Deterministic Policy Engine"]
    POLICY --> GW["Tool Gateway<br/>single execution path"]
    GW --> ADAPTER["Fixed-argv adapters<br/>http_get, nmap, ffuf, nuclei,<br/>httpx, subfinder, exploit_poc ..."]
    ADAPTER --> EXT["Authorized target"]
    ADAPTER --> EV["Evidence<br/>SHA-256 artifacts"]
    ADAPTER --> INV["Assets / Services /<br/>Recon endpoints / Coverage / Leads"]
    ADAPTER --> FIND["Findings"]
    GW --> AUDIT["Append-only Audit"]
    GW --> JOBQ["Jobs queue"]
    JOBQ --> WORKER["Worker<br/>priority: plans > loops > jobs"]

    INGEST --> FIND
    INGEST --> EV
    INGEST --> ANALYZE["OrchestratorAgent<br/>analysis pipeline"]
    ANALYZE --> FIND
    ANALYZE --> RISK["Risk assessments + agent_runs"]

    PLAN --> MOTOR["Master Orchestrator<br/>planner + cycle driver"]
    MOTOR -->|"planner payload:<br/>project snapshot, recon context,<br/>research context, validation context,<br/>objective, task catalog"| LLM["LLM Provider<br/>budget wrapper"]
    LLM -->|"JSON tasks with depends_on"| MOTOR
    MOTOR --> TASKS["Persisted task DAG<br/>plan_tasks"]

    TASKS --> REG["Agent Registry / Task Dispatch"]
    REG --> RECONSUITE["recon_suite<br/>8 passive recon agents"]
    REG --> LOOP["recon_loop<br/>active, gateway-gated"]
    REG --> RESEARCHSUITE["research_suite<br/>6 research agents"]
    REG --> VALSUITE["validation_suite<br/>5 validation agents"]
    REG --> ANALYZE
    REG --> EXPLSUITE["exploitation_suite<br/>confirmed-only PoC sweep"]
    REG --> REPORT["report_generate"]

    RECONSUITE --> INV
    LOOP --> GW
    RESEARCHSUITE --> RITEMS["Research items<br/>CVE/CWE/evidence/validation status"]
    VALSUITE --> VRECS["Validation records<br/>confirmed/refuted/inconclusive"]
    VRECS -->|"confirmed only"| EXPLSUITE
    EXPLSUITE --> EXPLREQ["Exploitation requests<br/>copilot pending / auto"]
    EXPLREQ --> GW
    VRECS --> REPORT
    RITEMS --> REPORT
    FIND --> REPORT
    RISK --> REPORT
    REPORT -->|"draft only"| REP
```

## 2. Master assessment plan loop

```mermaid
flowchart TD
    A["create_assessment_plan"] --> B["Preflight snapshot<br/>authorization + allow scope rules<br/>passive vs active required"]
    B -->|"active requested but preflight fails"| BFAIL["422 plan_preflight_failed<br/>audit plan.preflight_failed"]
    B -->|"passive or active allowed"| C["Persist AssessmentPlan<br/>limits: max_tasks, max_cycles,<br/>max_replans, deadline, retries,<br/>require_evidence_validation"]
    C --> D["Cycle start<br/>revalidate runtime authorization/scope<br/>check deadline + max_cycles"]
    D -->|"blocked"| Z["Decision blocked<br/>audit plan.decided"]
    D -->|"ok"| E{"First cycle or resume?"}

    E -->|"first cycle"| F{"LLM budget available?"}
    F -->|"yes"| G["Call planner with:<br/>orchestration_mode, project_snapshot,<br/>recon context, research context,<br/>validation context, objective,<br/>allow_recon_loop, task catalog"]
    G -->|"valid JSON tasks"| H["Normalize/validate tasks<br/>allowlist, params, dedupe,<br/>depends_on indexes"]
    G -->|"error/invalid"| FB
    F -->|"no"| FB["Deterministic fallback tasks<br/>standard: analysis_* + report<br/>autonomous: recon_loop, recon_suite,<br/>research_suite, validation_suite,<br/>analysis_*, report"]
    H --> I["Persist task DAG<br/>input_summary: objective, planner"]
    FB --> I

    E -->|"resume"| J["Settle awaiting_approval task<br/>recon_loop resumes job result"]
    J -->|"still awaiting"| PAUSE["Plan awaiting_approval<br/>stop_reason approval_required"]
    J -->|"completed/failed"| K

    I --> K["Parallel ready-task scheduler<br/>global + project concurrency cap<br/>deps must be completed"]
    K --> L["Dispatch via Registry:<br/>suites, passive agents, recon_loop,<br/>exploitation_suite, report_generate"]
    L --> M["TaskResult<br/>status, output_summary,<br/>error, retryable, loop_run_id, report_id"]
    M --> N{"Task status"}
    N -->|"failed + retryable +<br/>attempts left"| R["Reset pending, attempt_count++<br/>audit plan.task_retry_scheduled"]
    R --> K
    N -->|"failed / blocked / cancelled"| X["Stop starting tasks<br/>skip dependents, plan failed/blocked"]
    N -->|"awaiting_approval"| PAUSE
    N -->|"completed"| O{"Pending tasks remain?"}
    O -->|"yes"| K
    O -->|"no"| P["Observe project state:<br/>findings, unvalidated, unassessed,<br/>evidence, assets, services, reports"]
    P --> Q{"Gaps found?"}
    Q -->|"no"| W["Complete<br/>warnings only if report missing"]
    Q -->|"yes and capacity"| R2["Replan: LLM (observation + gaps +<br/>existing tasks + recon context) or<br/>deterministic suggestions"]
    R2 -->|"tasks appended depending on<br/>completed tasks"| R3["replan_count++, audit plan.replanned"]
    R3 --> K
    Q -->|"limits/slots exhausted"| S{"Unresolved validation gaps and<br/>require_evidence_validation?"}
    S -->|"yes, not yet acknowledged"| RV["Pause awaiting_approval<br/>outcome await_review<br/>stop_reason review_required"]
    S -->|"no or acknowledged"| W2["Complete with warnings<br/>unresolved_gaps / report_not_generated"]
    RV -->|"Resume acknowledges review"| K
```

Gaps observed deterministically: `untriaged_findings`, `unvalidated_findings`,
`unassessed_findings`, `missing_recon`, `missing_report`.

## 3. Analysis pipeline (ingest / `analyze`)

```mermaid
sequenceDiagram
    participant OP as Operator
    participant ING as Ingestion
    participant DB as Session / DB
    participant ORCH as OrchestratorAgent
    participant REC as ReconAgent
    participant VULN as VulnAnalystAgent
    participant EVID as EvidenceValidatorAgent
    participant RISK as RiskAnalystAgent
    participant LLM as LLM

    OP->>ING: CSV/JSON report file
    ING->>DB: normalize records, dedupe findings,<br/>store raw + proof evidence
    OP->>ORCH: run_project_analysis
    ORCH->>REC: AgentContext(session, project, budgeted provider)
    REC->>DB: read assets, services
    REC->>LLM: inventory JSON -> narrative
    REC-->>ORCH: asset/service counts, relationships, gaps
    ORCH->>VULN: same context
    VULN->>DB: read findings, evidence counts
    VULN->>LLM: findings JSON -> CVE/CWE/CVSS interpretations,<br/>likely_false_positive + reason
    VULN-->>ORCH: findings_analyzed, enriched, llm_error
    ORCH->>EVID: same context
    EVID->>DB: check evidence links/conflicts,<br/>preserve human decisions
    EVID-->>ORCH: supported / needs_review / unverified
    ORCH->>RISK: same context
    RISK->>DB: compute deterministic risk + priority
    RISK->>LLM: computed scores -> rationale only
    RISK-->>ORCH: risk_assessments, priority_counts
    ORCH->>DB: persist AgentRun per agent,<br/>analysis.completed audit
```

## 4. Recon loop (bounded, active)

```mermaid
sequenceDiagram
    participant OP as Operator / Plan
    participant LOOP as Recon Loop Driver
    participant DB as Project State
    participant LLM as Loop Planner LLM
    participant GW as Tool Gateway
    participant ADP as Adapter
    participant EV as Evidence / Inventory

    OP->>LOOP: run_recon_loop(max_iterations)
    LOOP->>DB: create LoopRun, load authorization + scope
    LOOP->>DB: build candidate actions from scope rules,<br/>assets, services, existing jobs, allowed methods
    loop each iteration until no candidates / paused / limit
      LOOP->>LLM: candidates JSON (index, method, target, port, protocol)
      LLM-->>LOOP: candidate_index + reason (or fallback candidates[0])
      LOOP->>GW: submit_tool_job(method, target, port,<br/>protocol, execute_sync=true)
      GW->>GW: policy + budget + params check
      alt approval required
        GW-->>LOOP: job pending_approval + ApprovalRequest
        LOOP->>DB: LoopRun awaiting_approval,<br/>step awaiting_approval, pending_job_id
        Note over OP,LOOP: Operator approves, then resumes loop
      else allowed/queued
        GW->>ADP: execute with resolved IP, fixed argv
        ADP->>EV: raw output -> evidence, assets/services,<br/>findings, recon endpoints, coverage
        EV-->>LOOP: job result/summary
        LOOP->>DB: LoopStep outcome, link coverage to loop run
      end
    end
    LOOP->>DB: LoopRun result_summary, AgentRun, audit
```

## 5. Research → Validation → Exploitation pipeline

```mermaid
flowchart LR
    subgraph R["research_suite (passive, no tool execution)"]
        RI["research_intake<br/>dossier summary + gaps"]
        RV["research_vuln<br/>knowledge base + LLM candidates"]
        REX["research_exposure<br/>exposure patterns"]
        REXPL["research_exploit<br/>reads prior research items"]
        RC["research_correlate"]
        RQA["research_validate<br/>QA: evidence/refs/confidence"]
        RI --> RV --> REX --> REXPL --> RC --> RQA
    end

    DB1["Project state:<br/>assets, services, endpoints,<br/>findings, evidence, coverage, leads,<br/>recon gaps"] --> RD["research_dossier"]
    RD --> R
    R -->|"upsert research_items<br/>deterministic + LLM-as-low-confidence"| RI_DB["research_items"]
    RI_DB -->|"validation_status needs_review/supported"| RQA

    subgraph V["validation_suite (deterministic, no LLM)"]
        VI["validation_intake<br/>queue + gaps"]
        VE["validation_evidence<br/>assess each item vs evidence"]
        VP["validation_precondition<br/>version/header/PUT/AJP checks"]
        VQ["validation_qa"]
        VS["validation_strategy<br/>confirmed/refuted/unconfirmed<br/>ready_for_next_phase"]
        VI --> VE --> VP --> VQ --> VS
    end
    RI_DB --> VD["research_dossier + items"]
    VD --> V
    V -->|"record_validation_result<br/>verdict: confirmed/refuted/<br/>inconclusive/needs_review/error"| VDB["validation_records"]
    VDB -->|"syncs research item validation_status"| RI_DB

    VDB -->|"confirmed records only"| SWEEP["exploitation_suite / sweep"]
    RI_DB --> APPL["catalog PoC applicability<br/>CVE / knowledge key match"]
    APPL --> SWEEP
    SWEEP -->|"create ExploitationRequest<br/>POC plan, expected evidence,<br/>rollback, stop conditions,<br/>scope snapshot, TTL"| ER["exploitation_requests"]
    ER -->|"copilot: pending_approval<br/>auto: submit directly"| APPROVAL["Operator approval<br/>confirm=true, recheck scope + confirmed"]
    APPROVAL --> GW["Gateway exploit_poc job<br/>submission + execution revalidation,<br/>single-use + TTL"]
    ER --> GW
    GW --> EV["evidence + outcome sync<br/>success/failure/inconclusive"]
```

## 6. Worker, gateway, approvals

```mermaid
flowchart TD
    W["Worker.run_once"] --> P["recover expired plan leases"]
    P --> P1{"Claim queued plan?"}
    P1 -->|"yes"| PE["heartbeat + process_queued_plan"]
    P1 -->|"no"| L1{"Claim queued loop?"}
    L1 -->|"yes"| LE["process_queued_loop_run"]
    L1 -->|"no"| J1{"Claim queued job?"}
    J1 -->|"yes"| JE["execute_job"]
    J1 -->|"no"| IDLE["sleep poll interval"]

    SUB["Gateway.submit_tool_job"] --> POL["PolicyEngine.evaluate_target<br/>authorization, scope, DNS,<br/>exclusions, risk tier, method"]
    POL -->|"denied"| DENY["audit policy_denied<br/>raise / mark denied"]
    POL -->|"allowed"| BUD["Budget check + adapter param validation<br/>+ exploit submission gate"]
    BUD --> REQ{"requires_approval?"}
    REQ -->|"yes"| PA["Job pending_approval +<br/>ApprovalRequest; audit approval.requested"]
    PA -->|"operator approve/deny"| DEC["Approval status update; audit"]
    DEC -->|"approved"| EXE["execute_job"]
    REQ -->|"no"| EXE

    EXE --> RE["Policy recheck at execution time<br/>fresh scope/auth/DNS"]
    RE --> AP{"requires approval and none approved?"}
    AP -->|"yes"| DENY2["denied approval_missing"]
    AP -->|"no"| EG{"method == exploit_poc?"}
    EG -->|"yes"| EXG["authorize_exploit_execution:<br/>confirmed verdict, scope, TTL,<br/>single-use, payload match"]
    EG -->|"no"| RUN
    EXG -->|"fail"| DENY3["denied exploitation gate"]
    EXG -->|"pass"| RUN["adapter.execute<br/>resolved IP, fixed argv, no shell"]
    RUN --> SAVE["persist hashed evidence,<br/>assets/services, live findings,<br/>recon endpoints/coverage,<br/>sync exploit outcome, audits"]
```

## Agent summary

| Agent / task | Type | Input | Output / side effects |
|---|---|---|---|
| Master planner | LLM planner | project/recon/research/validation context, task catalog, objective, limits | validated task DAG with `depends_on` |
| `analysis_recon` (ReconAgent) | Passive + optional LLM narrative | assets, services | inventory relationships, missing info, gaps |
| `analysis_vuln` (VulnAnalystAgent) | Passive + optional LLM enrichment | findings, evidence counts | CVE/CWE/CVSS interpretation, false-positive hints |
| `analysis_evidence` (EvidenceValidatorAgent) | Deterministic | findings, referenced evidence | supported/needs_review/unverified, preserves human review |
| `analysis_risk` (RiskAnalystAgent) | Deterministic score + optional LLM rationale | findings, asset details | risk score, priority, rationale |
| `recon_suite` (8 agents) | Passive + optional LLM narrative | recon snapshot, inventories, endpoints, coverage, leads | recon summaries, gaps, next-action suggestions |
| `recon_loop` | Active via gateway | authorization, scope, inventory, prior jobs | tool jobs, evidence, assets/services, endpoints, coverage, leads |
| `research_suite` (6 agents) | Passive + optional LLM candidates | research dossier, knowledge matches, existing items | `research_items` with CVE/CWE/confidence/validation status |
| `validation_suite` (5 agents) | Deterministic | research dossier + research items | `validation_records`, research validation status, strategy |
| `exploitation_suite` | Active, confirmed-only | confirmed validation records + catalog PoC applicability | `exploitation_requests`, copilot pending or auto gateway job |
| `report_generate` | Deterministic | stored evidence/findings/research/validation/risk | draft report, never approved/published |


## 7. Agent-centric bounded runtime loop (opt-in)

```mermaid
flowchart TD
    A["Claim session lease<br/>status created -> thinking"] --> B["Refresh state<br/>cancel / pause / revocation / deadline / no-progress checks"]
    B -->|"cancel"| CX["Finalize cancelled<br/>operator_cancelled"]
    B -->|"pause_requested"| PAUSE["Suspend waiting_human<br/>operator_pause"]
    B -->|"auth/scope revoked"| REV["Terminate<br/>authorization_revoked / scope_revoked"]
    B -->|"budget/turn/token<br/>reservation failed"| TERM["Terminate with typed reason"]
    B --> C["Reserve turn + token budgets<br/>claim inbox messages"]
    C --> D{"LLM provider available?"}
    D -->|"no"| FALLBACK["Deterministic fallback finish<br/>blocked / insufficient_evidence"]
    D -->|"yes"| E["Call LLM with:<br/>allowed actions/capabilities,<br/>campaign state, recent actions, inbox"]
    E --> PARSE{"Strict action contract<br/>valid?"}
    PARSE -->|"invalid"| INV["Record invalid action<br/>streak++, continue/terminate"]
    PARSE -->|"valid"| F{"Action type"}
    F -->|"request_tool"| TOOL["Capability/method check -><br/>gateway submit_tool_job<br/>execute_sync or pending approval"]
    F -->|"update_campaign_state / blackboard"| STATE["Versioned state update<br/>(mutable keys / optimistic version)"]
    F -->|"send_message / delegate / await_result"| COORD["Message bus, child session +<br/>budget grant, wait/wake"]
    F -->|"ask_human"| ASK["Suspend waiting_human<br/>needs_human"]
    F -->|"finish"| FIN{"Success criteria<br/>review required?"}
    FIN -->|"yes and not acknowledged"| REVREV["Suspend waiting_human<br/>await_review / needs_human"]
    FIN -->|"no or acknowledged"| DONE["Finalize completed/terminated/blocked<br/>auto result message to parent"]
    TOOL --> OBS["Persist action, observation,<br/>evidence/audit/provenance links"]
    STATE --> PROG["Compute progress signature delta<br/>update streak / no-progress policy"]
    COORD --> PROG
    OBS --> PROG
    PROG -->|"suspended"| WAIT["Suspend waiting_approval / waiting_child /<br/>waiting_message; release lease"]
    PROG -->|"continue"| B
    WAIT -->|"approval / result / message"| RESUME["Wake/requeue or resume session<br/>settle suspended action; budget checks"]
    RESUME --> B
```

## 8. Capability supervisor / goal campaign loop (M1–Phase 6)

```mermaid
flowchart LR
    OP["Operator / API / UI"] --> CAMP["Create goal campaign<br/>objective, success criteria, budgets,<br/>allowed agents, default caps"]
    CAMP --> SUP["Supervisor session<br/>coordination-only actions"]
    SUP -->|"delegate + budget grant"| CHILD["Child capability/specialist session<br/>parent link + message"]
    CHILD --> RUN["Deterministic capability/specialist runner<br/>or bounded runtime loop"]
    RUN --> HANDOFF["Typed handoff message<br/>recon/research/validation/<br/>analysis/exploitation/report/evidence"]
    HANDOFF --> WAKE["Wake parent / settle await_result"]
    WAKE --> SUP
    SUP -->|"pause / cancel / ack review"| CTRL["Operator controls<br/>pause flags, cancel, review ack"]
    SUP -->|"success criteria acknowledged"| FIN["Finish completed/terminated"]
    FIN --> TRACE["Trace + budgets + approvals +<br/>provenance graph + audit"]
    RUN -->|"active tool request"| GW["Gateway policy/approval<br/>(scope + approval gates)"]
    GW --> APPROVAL["Pending approval<br/>operator approve/deny"]
    APPROVAL --> WAKE
    OP --> PRESET["Deterministic workflow presets<br/>standard / recon_report /<br/>recon_research_recon / etc."]
    PRESET --> CAPS["Same capability services<br/>preconditions + hard gates"]
```

## 9. Provenance graph derivation

```mermaid
flowchart LR
    S["Sessions"] -->|"member_of"| C["Campaign"]
    S -->|"delegated_to"| CH["Child sessions"]
    A["Actions"] -->|"produced_by"| S
    S -->|"executed / requested"| CAP["Capability nodes"]
    A -->|"performs"| CAP
    S -->|"sent"| M["Messages"]
    M -->|"delivered_to"| S
    A -->|"references"| E["Evidence / findings / research /<br/>validation / reports / jobs / assets"]
    M -->|"references"| E
    L["entity_links + action/message refs"] --> E
```
