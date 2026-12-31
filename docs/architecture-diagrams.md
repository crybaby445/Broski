# Broski Architecture & Workflow Loops

Current architecture as implemented in `src/broski/agents`, `src/broski/domain`,
`src/broski/tools`, and `src/broski/api`.

Key rule: agents do not call each other directly. They share a SQLAlchemy `Session`
and domain services (`AgentContext`), persist state in the database, and receive
compact JSON snapshots. Every tool execution goes through the Tool Gateway.

---

## 1. High-level architecture

```mermaid
flowchart TB
    subgraph SURFACE["Operator Surface"]
        UI["Web UI"]
        API["REST API"]
        CLI["CLI"]
        SCHED["Scheduler / operator trigger"]
    end

    subgraph CONTROL["Orchestration & Dispatch"]
        MASTER["Master Orchestrator<br/>assessment plan planner + cycle driver"]
        PRESET["Workflow Preset Runner<br/>deterministic fallback"]
        ANORCH["OrchestratorAgent<br/>ingest / analyze pipeline"]
        REG["Agent Registry<br/>task + definition catalog"]
        WORKER["JobWorker<br/>priority: plans > loops > jobs"]
    end

    subgraph AGENTS["Agent Families"]
        RECON_SUITE["recon_suite<br/>8 passive recon agents"]
        RECON_LOOP["recon_loop<br/>bounded active loop"]
        ANALYSIS["Analysis pipeline<br/>ReconAgent + VulnAnalystAgent<br/>+ EvidenceValidatorAgent + RiskAnalystAgent"]
        RESEARCH["research_suite<br/>6 passive research agents"]
        VALIDATION["validation_suite<br/>5 deterministic validation agents"]
        EXPLOIT["exploitation_suite<br/>confirmed-only PoC sweep"]
        REPORT["report_generate<br/>draft only"]
        RUNTIME["Bounded Agent Runtime<br/>opt-in agent_loop sessions"]
        SUPERVISOR["Supervisor / Goal Campaign<br/>M1 + capability supervisor"]
    end

    subgraph LLM["LLM Layer"]
        BUDGET["BudgetedProvider<br/>call/token + agent budget reservations"]
        PROV["Provider abstraction<br/>OpenAI-compatible / Anthropic /<br/>Bedrock / CLI bridge"]
    end

    subgraph SAFETY["Gateway & Safety"]
        POLICY["Deterministic Policy Engine<br/>authorization, scope, DNS,<br/>exclusions, risk tier, method"]
        GW["Tool Gateway<br/>single execution path"]
        APPROVAL["Approval Requests<br/>operator approve / deny"]
        ADAPTER["Fixed-argv Adapters<br/>nmap, httpx, ffuf, nuclei,<br/>subfinder, exploit_poc, ..."]
    end

    subgraph STATE["Shared Project State"]
        PROJ["Project<br/>authorization + scope rules + limits"]
        DB["Database<br/>plans, loop_runs, jobs, agent_runs,<br/>assets, services, evidence, findings,<br/>research_items, validation_records,<br/>exploitation_requests, reports,<br/>agent_campaigns/sessions/actions/<br/>messages/blackboard/budgets,<br/>entity_links, audit events"]
    end

    EXT["Authorized Targets"]

    UI --> API
    CLI --> API
    API --> MASTER
    API --> PRESET
    API --> RECON_LOOP
    API --> RUNTIME
    API --> SUPERVISOR
    API --> ANORCH
    API --> PROJ
    SCHED --> WORKER

    MASTER --> REG
    PRESET --> REG
    ANORCH --> ANALYSIS
    REG --> RECON_SUITE
    REG --> RECON_LOOP
    REG --> ANALYSIS
    REG --> RESEARCH
    REG --> VALIDATION
    REG --> EXPLOIT
    REG --> REPORT
    REG --> RUNTIME
    REG --> SUPERVISOR

    MASTER --> BUDGET
    RECON_SUITE --> BUDGET
    RECON_LOOP --> BUDGET
    ANALYSIS --> BUDGET
    RESEARCH --> BUDGET
    RUNTIME --> BUDGET
    SUPERVISOR --> BUDGET
    BUDGET --> PROV

    RECON_LOOP --> GW
    RUNTIME --> GW
    SUPERVISOR --> GW
    EXPLOIT --> GW
    GW --> POLICY
    GW --> APPROVAL
    APPROVAL --> GW
    GW --> ADAPTER
    ADAPTER --> EXT
    ADAPTER --> DB
    GW --> DB

    WORKER --> MASTER
    WORKER --> RECON_LOOP
    WORKER --> GW

    MASTER --> DB
    PRESET --> DB
    ANORCH --> DB
    RECON_SUITE --> DB
    RESEARCH --> DB
    VALIDATION --> DB
    EXPLOIT --> DB
    REPORT --> DB
    RUNTIME --> DB
    SUPERVISOR --> DB
    PROJ --> DB
```

Notes:
- Default execution is deterministic plans/presets; the bounded agent runtime and
  goal campaigns are opt-in.
- `evidence` capture/provenance is a platform invariant on every gateway execution.
- Agent definitions are registered in `agents/registry.py`; task types map to passive
  agents, suites, active loops, or `agent_loop`.

---

## 2. Loop: Master assessment plan (plan → execute → observe → replan)

```mermaid
flowchart TD
    A["create_assessment_plan"] --> B["Preflight snapshot<br/>authorization + allow scope rules<br/>passive vs active required"]
    B -->|"active requested, preflight fails"| BF["422 plan_preflight_failed<br/>audit plan.preflight_failed"]
    B -->|"passive or active allowed"| C["Persist AssessmentPlan<br/>limits: max_tasks, max_cycles,<br/>max_replans, deadline, retries,<br/>require_evidence_validation"]
    C --> D["Cycle start<br/>revalidate authorization/scope<br/>check deadline + max_cycles"]
    D -->|"blocked"| Z["Decision blocked<br/>audit plan.decided"]
    D -->|"ok"| E{"First cycle or resume?"}

    E -->|"first cycle"| F{"LLM planner budget available?"}
    F -->|"yes"| G["Call planner with:<br/>orchestration_mode, project snapshot,<br/>recon/research/validation context,<br/>objective, task catalog"]
    G -->|"valid JSON tasks"| H["Normalize/validate tasks<br/>allowlist, params, dedupe,<br/>depends_on indexes"]
    G -->|"error or invalid"| FB["Deterministic fallback tasks<br/>standard or autonomous defaults"]
    F -->|"no"| FB
    H --> I["Persist task DAG<br/>plan_tasks"]
    FB --> I

    E -->|"resume"| J["Settle awaiting_approval task<br/>recon_loop resumes job result<br/>agent_loop resumes agent session"]
    J -->|"still awaiting"| PAUSE["Plan awaiting_approval<br/>stop_reason approval_required"]
    J -->|"completed/failed"| K

    I --> K["Parallel ready-task scheduler<br/>global + project concurrency cap<br/>dependencies must be completed"]
    K --> L["Dispatch via Registry:<br/>recon_suite, recon_loop,<br/>research_suite, validation_suite,<br/>exploitation_suite, analysis_*,<br/>report_generate, agent_loop"]
    L --> M["TaskResult<br/>status, output_summary, error,<br/>retryable, loop_run_id,<br/>agent_session_id, report_id"]
    M --> N{"Task status"}
    N -->|"failed + retryable<br/>+ attempts left"| R["Reset pending, attempt_count++<br/>audit plan.task_retry_scheduled"]
    R --> K
    N -->|"failed / blocked / cancelled"| X["Stop starting tasks<br/>skip dependents, plan failed/blocked"]
    N -->|"awaiting_approval"| PAUSE
    N -->|"completed"| O{"Pending tasks remain?"}
    O -->|"yes"| K
    O -->|"no"| P["Observe project state:<br/>findings, unvalidated, unassessed,<br/>evidence, assets, services, reports"]
    P --> Q{"Gaps found?"}
    Q -->|"no"| W["Complete"]
    Q -->|"yes and capacity"| R2["Replan: LLM or deterministic<br/>suggestions from observation"]
    R2 -->|"tasks appended"| R3["replan_count++<br/>audit plan.replanned"]
    R3 --> K
    Q -->|"limits/slots exhausted"| S{"Unresolved validation gaps and<br/>require_evidence_validation?"}
    S -->|"yes, not acknowledged"| RV["Pause awaiting_approval<br/>outcome await_review<br/>stop_reason review_required"]
    S -->|"no or acknowledged"| W2["Complete with warnings<br/>unresolved_gaps / report_not_generated"]
    RV -->|"resume acknowledges review"| K
```

Observed gap codes: `untriaged_findings`, `unvalidated_findings`,
`unassessed_findings`, `missing_recon`, `missing_report`.

---

## 3. Loop: Recon loop (bounded, active, gateway-gated)

```mermaid
sequenceDiagram
    participant OP as Operator / Plan / Worker
    participant LOOP as Recon Loop Driver
    participant DB as Project State
    participant LLM as Loop Planner LLM
    participant GW as Tool Gateway
    participant ADP as Adapter
    participant EV as Evidence / Inventory

    OP->>LOOP: run_recon_loop(max_iterations)
    LOOP->>DB: create LoopRun, load authorization + scope
    LOOP->>DB: settle pending job on resume
    loop while iterations < max_iterations
        LOOP->>DB: build candidates from scope rules,<br/>assets, services, existing jobs,<br/>allowed methods; skip attempted
        alt no candidates
            LOOP->>LOOP: complete / no_candidates or<br/>blocked / all_candidates_denied
        else candidates available
            LOOP->>LLM: candidate list JSON
            LLM-->>LOOP: candidate_index + reason<br/>or deterministic fallback candidates[0]
            LOOP->>GW: submit_tool_job(method, target, port,<br/>protocol, execute_sync=true)
            GW->>GW: policy + budget + params + exploit gate
            alt approval required
                GW-->>LOOP: job pending_approval + ApprovalRequest
                LOOP->>DB: LoopRun awaiting_approval,<br/>step awaiting_approval,<br/>pending_job_id
                Note over OP,LOOP: Operator approves; resume settles job
            else allowed / queued
                GW->>ADP: execute fixed argv, resolved IP
                ADP->>EV: raw output -> evidence, assets/services,<br/>findings, recon endpoints, coverage, leads
                EV-->>LOOP: job result / summary
                LOOP->>DB: LoopStep outcome,<br/>link coverage to loop run
            else denied or error
                GW-->>LOOP: PolicyDenied / error
                LOOP->>DB: LoopStep denied/error<br/>continue or stop on budget/loop error
            end
        end
    end
    LOOP->>DB: LoopRun result_summary,<br/>AgentRun, audit event
```

Stop reasons include: `no_candidates`, `max_iterations`, `all_candidates_denied`,
`approval_required`, `budget_exhausted`, `loop_error`, `missing_authorization`,
`approval_denied`.

---

## 4. Workflow: Analysis pipeline (ingest / `analyze`)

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

    OP->>ING: CSV / JSON report file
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

This pipeline is single-pass per invocation but is re-entered by plan replans,
capability executions (`analysis_findings`), and workflow presets.

---

## 5. Loop: Research → Validation → Exploitation

```mermaid
flowchart LR
    subgraph R["research_suite (passive, no tool execution)"]
        RI["research_intake"] --> RV["research_vuln"]
        RV --> REX["research_exposure"]
        REX --> REXPL["research_exploit"]
        REXPL --> RC["research_correlate"]
        RC --> RQA["research_validate (QA)"]
    end

    DB1["Project state:<br/>assets, services, endpoints,<br/>findings, evidence, coverage,<br/>leads, recon gaps"] --> RD["research_dossier"]
    RD --> R
    R -->|"upsert research_items<br/>deterministic + LLM candidates"| RI_DB["research_items"]
    RI_DB -->|"validation_status<br/>needs_review / supported"| RQA

    subgraph V["validation_suite (deterministic, no LLM)"]
        VI["validation_intake"] --> VE["validation_evidence"]
        VE --> VP["validation_precondition"]
        VP --> VQ["validation_qa"]
        VQ --> VS["validation_strategy"]
    end

    RI_DB --> VD["research_dossier + items"]
    VD --> V
    V -->|"record_validation_result<br/>confirmed / refuted /<br/>inconclusive / needs_review / error"| VDB["validation_records"]
    VDB -->|"sync research item validation_status"| RI_DB

    VDB -->|"confirmed records only"| SWEEP["exploitation_suite / sweep"]
    RI_DB --> APPL["catalog PoC applicability<br/>CVE / knowledge key match"]
    APPL --> SWEEP
    SWEEP -->|"create ExploitationRequest<br/>POC plan, expected evidence,<br/>rollback, stop conditions,<br/>scope snapshot, TTL"| ER["exploitation_requests"]
    ER -->|"copilot: pending_approval<br/>auto: submit directly"| APPROVAL["Operator approval<br/>confirm=true; recheck scope<br/>+ confirmed verdict"]
    APPROVAL --> GW["Gateway exploit_poc job<br/>submission + execution revalidation,<br/>single-use + TTL"]
    ER --> GW
    GW --> EV["evidence + outcome sync<br/>success / failure / inconclusive"]
```

Re-entry behavior:
- `exploitation_sweep` is fail-closed on `confirmed_validation_record`,
  `authorization_present`, and `scope_allow`.
- Presets and supervisor campaigns can repeat recon/research rounds; repeated work is
  deduplicated by fingerprints and validation records are upserted.

---

## 6. Loop: Opt-in bounded agent runtime (`agent_loop` / campaigns)

```mermaid
flowchart TD
    A["Claim session lease<br/>status created -> thinking"] --> B["Refresh state<br/>cancel / pause / revocation /<br/>deadline / no-progress checks"]
    B -->|"cancel"| CX["Finalize cancelled<br/>operator_cancelled"]
    B -->|"pause_requested"| PAUSE["Suspend waiting_human<br/>operator_pause"]
    B -->|"auth/scope revoked"| REV["Terminate<br/>authorization_revoked / scope_revoked"]
    B -->|"budget/turn/token<br/>reservation failed"| TERM["Terminate with typed reason"]
    B --> C["Reserve turn + token budgets<br/>claim inbox messages"]
    C --> D{"LLM provider available?"}
    D -->|"no"| FALLBACK["Deterministic fallback finish<br/>blocked / insufficient_evidence"]
    D -->|"yes"| E["Call LLM with:<br/>allowed actions/capabilities,<br/>campaign state, recent actions, inbox"]
    E --> PARSE{"Strict action contract<br/>valid?"}
    PARSE -->|"invalid"| INV["Record invalid action<br/>streak++, continue / terminate"]
    PARSE -->|"valid"| F{"Action type"}
    F -->|"request_tool"| TOOL["Capability/method check -><br/>gateway submit_tool_job<br/>execute_sync or pending approval"]
    F -->|"update_campaign_state / blackboard"| STATE["Versioned state update<br/>mutable keys / optimistic version"]
    F -->|"send_message / delegate / await_result"| COORD["Message bus, child session<br/>+ budget grant, wait/wake"]
    F -->|"ask_human"| ASK["Suspend waiting_human<br/>needs_human"]
    F -->|"finish"| FIN{"Success criteria<br/>review required?"}
    FIN -->|"yes and not acknowledged"| REVREV["Suspend waiting_human<br/>await_review / needs_human"]
    FIN -->|"no or acknowledged"| DONE["Finalize completed/terminated/blocked<br/>auto result message to parent"]
    TOOL --> OBS["Persist action, observation,<br/>evidence/audit/provenance links"]
    STATE --> PROG["Compute progress signature delta<br/>update streak / no-progress policy"]
    COORD --> PROG
    OBS --> PROG
    PROG -->|"suspended"| WAIT["Suspend waiting_approval /<br/>waiting_child / waiting_message;<br/>release lease"]
    PROG -->|"continue"| B
    WAIT -->|"approval / result / message"| RESUME["Wake/requeue or resume session<br/>settle suspended action;<br/>budget checks"]
    RESUME --> B
```

Runtime-owned safety properties:
- Exactly one validated action per turn; invalid output never executes.
- Supervision is structural: `SUPERVISOR_ACTION_SET` has no `request_tool` and no
  capabilities.
- Tool execution always routes through the gateway; approvals pause and resume the
  session with fresh policy/scope revalidation.
- No-progress detection uses action, observation, and hypothesis fingerprints plus a
  progress signature over project/campaign state.

---

## 7. Loop: Supervisor / goal campaign (M1 and capability supervisor)

```mermaid
flowchart LR
    OP["Operator / API / UI"] --> CAMP["Create goal campaign<br/>objective, success criteria,<br/>budgets, allowed agents,<br/>no-progress policy"]
    CAMP --> SUP["Supervisor session<br/>coordination-only actions"]
    SUP -->|"delegate + budget grant"| CHILD["Child session<br/>specialist or capability agent"]
    CHILD --> RUN["Deterministic specialist/capability runner<br/>or bounded runtime loop"]
    RUN --> HANDOFF["Typed handoff message<br/>recon_summary / research_items /<br/>validation_verdicts / analysis_summary /<br/>exploitation_candidates / report_input /<br/>evidence_summary"]
    HANDOFF --> WAKE["Wake parent / settle await_result"]
    WAKE --> SUP
    SUP -->|"update_campaign_state"| STATE["Campaign state:<br/>hypotheses, gaps,<br/>completed_capabilities,<br/>in_flight, evidence_ids, decisions"]
    STATE --> SUP
    SUP -->|"pause / cancel / ack review"| CTRL["Operator controls<br/>pause flags, cancel,<br/>review acknowledgement"]
    SUP -->|"success criteria acknowledged"| FIN["Finish completed / terminated"]
    FIN --> TRACE["Trace + budgets + approvals +<br/>provenance graph + audit"]
    RUN -->|"active tool request"| GW["Gateway policy/approval<br/>scope + approval gates"]
    GW --> APPROVAL["Pending approval<br/>operator approve / deny"]
    APPROVAL --> WAKE
    OP --> PRESET["Workflow presets<br/>standard_assessment / recon_report /<br/>recon_research_recon / etc."]
    PRESET --> CAPS["Shared capability executor<br/>preconditions + hard gates"]
```

M1 specifics: supervisor delegates only to passive `recon_specialist` /
`research_specialist`; deterministic specialist runners execute automatically when the
supervisor suspends waiting for a child. Capability supervisor extends the same loop to
`recon_agent`, `analysis_agent`, `research_agent`, `validation_agent`,
`evidence_agent`, `exploitation_agent`, and `reporting_agent`.

---

## 8. Loop: Worker + gateway approval cycle

```mermaid
flowchart TD
    W["JobWorker.run_once"] --> P["Recover expired plan leases"]
    P --> P1{"Claim queued plan?"}
    P1 -->|"yes"| PE["Heartbeat + process_queued_plan"]
    P1 -->|"no"| L1{"Claim queued loop?"}
    L1 -->|"yes"| LE["process_queued_loop_run"]
    L1 -->|"no"| J1{"Claim queued job?"}
    J1 -->|"yes"| JE["execute_job"]
    J1 -->|"no"| IDLE["Sleep poll interval"]
    PE --> LOOP["run_once returns True"]
    LE --> LOOP
    JE --> LOOP
    LOOP --> W

    SUB["Gateway.submit_tool_job"] --> POL["PolicyEngine.evaluate_target<br/>authorization, scope, DNS,<br/>exclusions, risk tier, method"]
    POL -->|"denied"| DENY["audit policy_denied<br/>raise / mark denied"]
    POL -->|"allowed"| BUD["Budget check + adapter param validation<br/>+ exploit submission gate"]
    BUD --> REQ{"requires_approval?"}
    REQ -->|"yes"| PA["Job pending_approval +<br/>ApprovalRequest; audit approval.requested"]
    PA -->|"operator approve / deny"| DEC["Approval status update; audit"]
    DEC -->|"approved"| EXE["execute_job"]
    REQ -->|"no"| EXE

    EXE --> RE["Policy recheck at execution time<br/>fresh scope/auth/DNS"]
    RE --> AP{"Requires approval and<br/>none approved?"}
    AP -->|"yes"| DENY2["denied approval_missing"]
    AP -->|"no"| EG{"method == exploit_poc?"}
    EG -->|"yes"| EXG["authorize_exploit_execution:<br/>confirmed verdict, scope, TTL,<br/>single-use, payload match"]
    EG -->|"no"| RUN["adapter.execute<br/>resolved IP, fixed argv, no shell"]
    EXG -->|"fail"| DENY3["denied exploitation gate"]
    EXG -->|"pass"| RUN
    RUN --> SAVE["Persist hashed evidence,<br/>assets/services, live findings,<br/>recon endpoints/coverage,<br/>sync exploit outcome, audits"]
    SAVE --> SYNC["Queue/resume linked loop or plan<br/>on approval decision"]
    SYNC --> W
```

---

## 9. Loop: Deterministic workflow presets (fallback path)

```mermaid
flowchart TD
    A["run_workflow_preset"] --> B["Audit workflow.preset_started"]
    B --> C["Next preset step"]
    C --> D["execute_capability<br/>check hard preconditions"]
    D -->|"precondition fails + optional"| E["Record skipped step"]
    D -->|"precondition fails + required"| F["Audit workflow.preset_failed<br/>raise"]
    D -->|"ok"| G["Execute capability<br/>recon/research/validation/analysis/<br/>evidence/exploitation/reporting"]
    G --> H["Record WorkflowStepResult + handoff"]
    E --> I{"More steps?"}
    H --> I
    I -->|"yes"| C
    I -->|"no"| J["Audit workflow.preset_completed<br/>return result"]
```

Preset examples:
- `standard_assessment`: recon → optional research → optional validation → optional
  analysis → evidence review → draft report.
- `recon_research_recon` / `research_repeat`: non-linear or repeated step sequences.
- `recon_report`: skips validation and exploitation.
- `exploitation_review`: single hard-gated `exploitation_sweep`.

---

## 9.1 Workflow: Passive recon suite (`recon_suite`)

```mermaid
flowchart TD
    A["Plan task recon_suite<br/>run_recon_analysis_suite"] --> B["Load project<br/>wrap provider in BudgetedProvider"]
    B --> C["Build AgentContext<br/>session, settings, project,<br/>actor, provider"]
    C --> D["Run fixed RECON_SUITE_AGENTS sequence"]
    D --> A1["ReconIntakeAgent"]
    A1 --> A2["DnsSubdomainAgent"]
    A2 --> A3["WebSurfaceAgent"]
    A3 --> A4["PortServiceAgent"]
    A4 --> A5["ContentDiscoveryAgent"]
    A5 --> A6["ReconCorrelationAgent"]
    A6 --> A7["ReconStrategyAgent"]
    A7 --> A8["ReconQAAgent"]
    A8 --> E["Per agent: input_summary -> execute<br/>read stored inventory/evidence,<br/>optional LLM narrative"]
    E --> F["Persist AgentRun per agent<br/>+ agent.run audit"]
    F --> G["Aggregate outcomes<br/>succeeded / partial / failed"]
    G --> H["ReconSuiteSummary<br/>agents, run ids, outputs,<br/>llm usage/errors"]
```

Boundaries: passive only, reads existing project state, no gateway submission, no
approvals, no external target contact, no new evidence/assets.

---

## 9.2 Workflow: Active recon loop (`recon_loop`)

```mermaid
flowchart TD
    A["Plan task recon_loop<br/>run_recon_loop"] --> B["Create/load LoopRun<br/>authorization + scope + max_iterations"]
    B --> C{"Authorization present?"}
    C -->|"no"| Z["blocked<br/>missing_authorization"]
    C -->|"yes"| D["Settle pending job on resume"]
    D --> E{"iterations < max_iterations?"}
    E -->|"no"| Z2["max_iterations"]
    E -->|"yes"| F["Build candidates from scope rules,<br/>assets, services, existing jobs,<br/>allowed methods; exclude attempted"]
    F --> G{"Candidates available?"}
    G -->|"no"| H["completed / no_candidates<br/>or blocked / all_candidates_denied"]
    G -->|"yes"| I["Optional LLM selects candidate_index<br/>fallback candidates[0]"]
    I --> J["gateway.submit_tool_job<br/>execute_sync=true"]
    J --> K{"Gateway result"}
    K -->|"pending_approval"| L["LoopStep awaiting_approval<br/>LoopRun awaiting_approval<br/>save pending_job_id<br/>pause for operator approval"]
    L -->|"approved + resume"| D
    K -->|"policy denied / error"| M["LoopStep denied/error<br/>continue, or stop on<br/>budget_exhausted / loop_error"]
    M --> E
    K -->|"queued / succeeded"| N["Policy + budget + params + exploit gate<br/>adapter executes fixed argv"]
    N --> O["Persist evidence, assets/services,<br/>findings, endpoints, coverage, leads"]
    O --> P["LoopStep outcome, iterations++"]
    P --> E
    E -->|"finished"| Q["LoopRun result_summary<br/>AgentRun + audit"]
```

Boundaries: active only through the gateway; policy, budget, scope, and approval gates
apply; external adapters execute; results become evidence and inventory state.

---

## 10. Agent & workflow reference

| Component | File | Role | Loop / mode |
|---|---|---|---|
| Master Orchestrator | `agents/master.py` | Plan creation, DAG scheduling, retries, observe/replan, approval/ review gates | Bounded plan loop |
| Recon Loop Driver | `agents/loop.py` | Candidate generation, LLM selection, gateway jobs, loop steps | Bounded active loop |
| Recon Suite | `agents/recon_specialists.py` | 8 passive recon agents | Single-pass per call; re-invocable |
| Research Suite | `agents/research_specialists.py` | 6 passive research agents | Single-pass per call; re-invocable |
| Validation Suite | `agents/validation_specialists.py` | 5 deterministic validation agents | Single-pass per call; re-invocable |
| Analysis Agents | `agents/recon.py`, `vuln_analyst.py`, `evidence_validator.py`, `risk_analyst.py` | Ingest/analyze enrichment and risk scoring | Single-pass pipeline |
| Exploitation Suite | `domain/exploitation.py` | Confirmed-only PoC request sweep and execution gate | Approval-gated sweep |
| Reporting | `domain/reports.py` | Draft report generation only | Terminal draft step |
| Bounded Runtime | `agents/runtime.py` | Opt-in action loop with budgets, leases, no-progress, suspension/resume | Bounded agent loop |
| Minimal Supervisor | `agents/minimal_supervisor.py` | M1 coordination-only supervisor and passive specialists | Bounded campaign loop |
| Capability Supervisor | `agents/capability_supervisor.py`, `capability_agents.py`, `capability_executor.py` | Goal campaigns over capability agents with typed handoffs | Bounded campaign loop |
| Workflow Presets | `agents/workflow_presets.py` | Deterministic fallback pipelines callable over the same capabilities | Linear step loop |
| Worker & Gateway | `tools/worker.py`, `tools/gateway.py` | Queue priority processing, policy, approvals, execution, evidence | Queue + approval loop |
