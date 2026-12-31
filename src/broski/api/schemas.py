"""Pydantic request/response schemas for the Phase 1 API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ReconApprovalPolicy = Literal["auto", "consequential", "active"]


class ProjectCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    client: str | None = Field(default=None, max_length=200)
    owner_id: str | None = Field(default=None, max_length=128)
    restrictions: dict[str, Any] = Field(default_factory=dict)
    schedule_start: datetime | None = None
    schedule_end: datetime | None = None
    description: str | None = Field(default=None, max_length=4000)
    goal: str | None = Field(default=None, max_length=4000)
    default_max_tasks: int = Field(default=12, ge=1, le=12)
    default_allow_recon_loop: bool = True
    default_orchestration_mode: Literal["standard", "autonomous"] = "autonomous"
    default_recon_approval_policy: ReconApprovalPolicy = "auto"


class ProjectPreflightRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_url: str | None = Field(default=None, max_length=2048)
    authorizer: str | None = Field(default=None, max_length=200)
    approval_reference: str | None = Field(default=None, max_length=200)
    authorized_targets: list[str] = Field(default_factory=list)
    target_type: Literal["cidr", "ip", "domain"] | None = None
    target_value: str | None = Field(default=None, max_length=255)
    ports: list[int] | None = None
    protocols: list[str] | None = None
    methods: list[str] | None = None
    exploitation_mode: Literal["copilot", "auto"] | None = None
    exploitation_mode_confirm: bool = False
    default_max_tasks: int | None = Field(default=None, ge=1, le=12)


class ProjectCloneRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)


class ProjectUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    client: str | None = Field(default=None, max_length=200)
    owner_id: str | None = Field(default=None, max_length=128)
    status: Literal["draft", "active", "completed", "archived"] | None = None
    restrictions: dict[str, Any] | None = None
    schedule_start: datetime | None = None
    schedule_end: datetime | None = None
    description: str | None = Field(default=None, max_length=4000)
    goal: str | None = Field(default=None, max_length=4000)
    default_max_tasks: int | None = Field(default=None, ge=1, le=12)
    default_allow_recon_loop: bool | None = None
    default_orchestration_mode: Literal["standard", "autonomous"] | None = None
    default_recon_approval_policy: ReconApprovalPolicy | None = None


class AuthorizationUpsert(BaseModel):
    model_config = ConfigDict(extra="forbid")

    authorizer: str = Field(min_length=1, max_length=200)
    approval_reference: str = Field(min_length=1, max_length=200)
    authorized_targets: list[str] = Field(min_length=1)
    confirm: bool = False
    exploitation_mode: Literal["copilot", "auto"] | None = None
    exploitation_mode_confirm: bool = False


class ScopeRuleCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["allow", "exclude"]
    target_type: Literal["cidr", "ip", "domain"]
    target_value: str = Field(min_length=1, max_length=255)
    ports: list[int] | None = None
    protocols: list[str] | None = None
    methods: list[str] | None = None
    max_rate_per_second: float | None = Field(default=None, gt=0)
    max_concurrency: int | None = Field(default=None, ge=1)
    confirm: bool = False


class AgentBudgetLimitsInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_turns: int | None = Field(default=None, ge=0)
    max_tool_calls: int | None = Field(default=None, ge=0)
    max_tokens: int | None = Field(default=None, ge=0)
    max_cost_micros: int | None = Field(default=None, ge=0)
    max_runtime_seconds: int | None = Field(default=None, ge=0)
    max_child_agents: int | None = Field(default=None, ge=0)
    max_delegation_depth: int | None = Field(default=None, ge=0)
    max_concurrent_tasks: int | None = Field(default=None, ge=0)


class AgentCampaignCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    objective: str = Field(min_length=1, max_length=4000)
    success_criteria: list[str] = Field(default_factory=list)
    constraints: dict[str, Any] = Field(default_factory=dict)
    budget: AgentBudgetLimitsInput | None = None
    no_progress_threshold: int = Field(default=2, ge=1, le=50)
    no_progress_action: Literal["pause", "terminate"] = "terminate"
    start: bool = True
    allowed_agents: list[str] | None = None


class PolicyEvaluateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str = Field(min_length=1)
    method: str = Field(min_length=1)
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str | None = None


class ORMResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class AuthorizationResponse(ORMResponse):
    id: str
    project_id: str
    authorizer: str
    approval_reference: str
    authorized_targets: list[str]
    document_filename: str | None
    document_sha256: str | None
    created_at: datetime
    updated_at: datetime


class ScopeRuleResponse(ORMResponse):
    id: str
    project_id: str
    action: str
    target_type: str
    target_value: str
    ports: list[int] | None
    protocols: list[str] | None
    methods: list[str] | None
    max_rate_per_second: float | None
    max_concurrency: int | None
    created_at: datetime
    updated_at: datetime


class ProjectResponse(ORMResponse):
    id: str
    name: str
    client: str | None
    status: str
    owner_id: str | None
    exploitation_mode: str = "copilot"
    description: str | None = None
    goal: str = ""
    default_max_tasks: int = 12
    default_allow_recon_loop: bool = True
    default_orchestration_mode: str = "autonomous"
    default_recon_approval_policy: str = "auto"
    restrictions: dict[str, Any]
    schedule_start: datetime | None
    schedule_end: datetime | None
    created_at: datetime
    updated_at: datetime
    authorization: AuthorizationResponse | None = None
    scope_rules: list[ScopeRuleResponse] = Field(default_factory=list)


class AssessmentLLMBudgetInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_calls: int | None = Field(default=40, ge=1, le=1000)
    max_total_tokens: int | None = Field(default=200000, ge=1)
    phase_max_calls: dict[str, int] = Field(default_factory=dict)
    unlimited_confirmed: bool = False


class AssessmentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    objective: str | None = Field(default=None, max_length=4000)
    goals: list[str] | None = None
    label: str | None = Field(default=None, max_length=255)
    name: str | None = Field(default=None, max_length=255)
    exploitation_mode: Literal["copilot", "auto"] | None = None
    orchestration_mode: Literal["standard", "autonomous"] | None = None
    max_tasks: int | None = Field(default=None, ge=1, le=12)
    allow_recon_loop: bool | None = None
    recon_approval_policy: ReconApprovalPolicy | None = None
    exploitation_requires_validation: bool = True
    lab_allow_llm_poc: bool = False
    llm_budget: AssessmentLLMBudgetInput | None = None
    start: bool = True
    background: bool = True
    scheduled_for: datetime | None = None


class AssessmentResponse(BaseModel):
    id: str
    project_id: str
    run_number: int
    label: str | None = None
    name: str | None = None
    status: str
    objective: str | None = None
    goals_snapshot: list[str] = Field(default_factory=list)
    authorization_snapshot: dict[str, Any] | None = None
    scope_snapshot: list[dict[str, Any]] = Field(default_factory=list)
    config_snapshot: dict[str, Any] = Field(default_factory=dict)
    config_hash: str
    exploitation_mode: str
    recon_approval_policy: str = "auto"
    exploitation_requires_validation: bool = True
    lab_allow_llm_poc: bool = False
    orchestration_mode: str
    max_tasks: int
    allow_recon_loop: bool
    llm_budget: dict[str, Any] | None = None
    llm_calls: int = 0
    llm_total_tokens: int = 0
    llm_phase_calls: dict[str, int] = Field(default_factory=dict)
    created_by: str
    created_at: datetime | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    updated_at: datetime | None = None
    plan_id: str | None = None


class AssessmentCancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=500)


class AuditEventResponse(ORMResponse):
    id: int
    actor_id: str
    action: str
    entity_type: str
    entity_id: str
    project_id: str | None
    assessment_id: str | None = None
    before: dict[str, Any] | None = Field(default=None, validation_alias="before_state")
    after: dict[str, Any] | None = Field(default=None, validation_alias="after_state")
    details: dict[str, Any] | None = None
    created_at: datetime


class ToolSpecResponse(BaseModel):
    name: str
    tier: int
    requires_approval: bool
    implemented: bool
    description: str


class AgentCapabilityResponse(BaseModel):
    id: str
    domain: str
    description: str
    execution_class: str
    risk_tier: int
    approval_policy: str
    inputs: list[str] = Field(default_factory=list)
    outputs: list[str] = Field(default_factory=list)
    preconditions: list[str] = Field(default_factory=list)
    tool_methods: list[str] = Field(default_factory=list)
    agent_definition_ids: list[str] = Field(default_factory=list)
    produces_evidence: bool = False
    evidence_kinds: list[str] = Field(default_factory=list)
    progress_signals: list[str] = Field(default_factory=list)


class NucleiTemplateResponse(BaseModel):
    id: str
    name: str
    severity: str
    tags: list[str] = Field(default_factory=list)
    description: str = ""
    path: str = ""


class NucleiTemplateCatalogResponse(BaseModel):
    templates_dir: str
    count: int
    templates: list[NucleiTemplateResponse] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class ToolJobRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    method: str = Field(min_length=1, max_length=32)
    target: str = Field(min_length=1, max_length=512)
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str | None = Field(default=None, max_length=16)
    parameters: dict[str, Any] = Field(default_factory=dict)


class ApprovalDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=1000)


class ApprovalResponse(ORMResponse):
    id: str
    job_id: str
    project_id: str
    status: str
    requested_by: str
    action: str | None = None
    requesting_agent: str | None = None
    task_id: str | None = None
    decided_by: str | None
    reason: str | None
    created_at: datetime
    decided_at: datetime | None


class EvidenceResponse(ORMResponse):
    id: str
    project_id: str
    job_id: str | None
    kind: str
    filename: str
    artifact_path: str
    sha256: str
    size_bytes: int
    details: dict[str, Any]
    validation_status: str
    created_at: datetime


class AssetResponse(ORMResponse):
    id: str
    project_id: str
    kind: str
    identifier: str
    first_seen: datetime
    last_seen: datetime
    details: dict[str, Any]


class ServiceResponse(ORMResponse):
    id: str
    project_id: str
    asset_id: str
    port: int
    protocol: str
    name: str | None
    product: str | None
    version: str | None
    first_seen: datetime
    last_seen: datetime
    details: dict[str, Any]


class JobResponse(ORMResponse):
    id: str
    project_id: str
    method: str
    target: str
    port: int | None
    protocol: str | None
    parameters: dict[str, Any]
    status: str
    risk_tier: int | None
    requires_approval: bool
    limits: dict[str, Any]
    requested_by: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None
    result_summary: dict[str, Any] | None
    approvals: list[ApprovalResponse] = Field(default_factory=list)
    evidence: list[EvidenceResponse] = Field(
        default_factory=list, validation_alias="evidences"
    )


class RiskAssessmentResponse(ORMResponse):
    id: str
    finding_id: str
    project_id: str
    severity_score: float
    exploitability_score: float
    asset_criticality_score: float
    business_impact_score: float
    exposure_score: float
    evidence_quality_score: float
    computed_score: float
    computed_priority: str
    rationale: str
    llm_rationale: str | None
    llm_provider: str | None
    llm_model: str | None
    created_at: datetime
    updated_at: datetime


class FindingResponse(ORMResponse):
    id: str
    project_id: str
    title: str
    description: str
    severity: str
    cwe: str | None
    cve_refs: list[str]
    cvss_score: float | None
    cvss_vector: str | None
    asset_id: str | None
    asset_identifier: str | None
    port: int | None
    protocol: str | None
    service: str | None
    source: str
    source_name: str | None
    evidence_ids: list[str]
    validation_status: str
    dedupe_fingerprint: str
    dedupe_count: int
    details: dict[str, Any]
    created_at: datetime
    updated_at: datetime
    risk_assessment: RiskAssessmentResponse | None = None


class AgentRunResponse(ORMResponse):
    id: str
    project_id: str
    agent_name: str
    status: str
    input_summary: dict[str, Any]
    output_summary: dict[str, Any]
    provider: str | None
    model: str | None
    skill_id: str | None
    skill_version: str | None
    usage: dict[str, Any]
    error: str | None
    started_at: datetime
    finished_at: datetime
    created_at: datetime


class FindingValidationUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    validation_status: Literal["unverified", "supported", "needs_review", "verified", "rejected"]
    note: str | None = Field(default=None, max_length=2000)


class EvidenceValidationUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    validation_status: Literal["unvalidated", "supported", "contradictory", "verified", "rejected"]
    note: str | None = Field(default=None, max_length=2000)


class AnalysisSummaryResponse(BaseModel):
    project_id: str
    status: str
    agents: list[str]
    agent_run_ids: list[str]
    findings_analyzed: int
    findings_supported: int
    findings_needs_review: int
    findings_unverified: int
    risk_assessments: int
    llm_used: bool
    llm_calls: int = 0
    llm_total_tokens: int = 0
    llm_errors: list[str]


class ProjectSummaryResponse(BaseModel):
    project_id: str
    assessment_id: str | None = None
    active: bool
    state_hash: str
    assets: int
    services: int
    findings: int
    evidence: int
    pending_approvals: int
    jobs_by_status: dict[str, int]
    plans_by_status: dict[str, int]
    loops_by_status: dict[str, int]
    reports_by_status: dict[str, int]
    priority_counts: dict[str, int]
    validation_counts: dict[str, int]


class UserCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=128)
    role: Literal["admin", "operator", "viewer"] = "operator"
    display_name: str | None = Field(default=None, max_length=200)


class UserUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Literal["admin", "operator", "viewer"] | None = None
    active: bool | None = None
    display_name: str | None = Field(default=None, max_length=200)


class UserResponse(ORMResponse):
    id: str
    username: str
    display_name: str | None
    role: str
    active: bool
    api_key_prefix: str | None
    created_at: datetime
    updated_at: datetime


class UserCreatedResponse(UserResponse):
    api_key: str


class ProjectMemberCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str | None = Field(default=None, max_length=36)
    username: str | None = Field(default=None, max_length=128)
    role: Literal["operator", "viewer"] = "operator"


class ProjectMemberUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Literal["operator", "viewer"]


class ProjectMemberResponse(ORMResponse):
    id: str
    project_id: str
    user_id: str
    username: str
    display_name: str | None
    role: str
    created_by: str | None
    created_at: datetime
    updated_at: datetime


class LLMConfigResponse(BaseModel):
    provider: str
    model: str
    base_url: str | None
    api_key_env: str | None
    api_key_present: bool
    max_tokens: int
    timeout_seconds: float
    max_calls_per_analysis: int
    max_total_tokens_per_analysis: int


class ReconEndpointResponse(ORMResponse):
    id: str
    project_id: str
    asset_id: str | None
    url: str
    path: str | None
    status_code: int | None
    title: str | None
    content_type: str | None
    technology: list[str]
    source: str | None
    evidence_ids: list[str]
    details: dict[str, Any]
    first_seen: datetime
    last_seen: datetime


class ReconLeadResponse(ORMResponse):
    id: str
    project_id: str
    kind: str
    value: str
    source: str | None
    status: str
    evidence_ids: list[str]
    details: dict[str, Any]
    first_seen: datetime
    last_seen: datetime


class AutonomousReconRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    objective: str | None = Field(default=None, max_length=2000)
    max_tasks: int = Field(default=8, ge=1, le=12)
    allow_recon_loop: bool = True
    background: bool = True
    scheduled_for: datetime | None = None


class ReconCoverageResponse(ORMResponse):
    id: str
    project_id: str
    method: str
    target: str
    port: int | None
    protocol: str | None
    status: str
    job_id: str | None
    loop_run_id: str | None
    result_count: int
    details: dict[str, Any]
    first_seen: datetime
    last_seen: datetime


class ReconSuiteResponse(BaseModel):
    project_id: str
    status: str
    agents: list[str]
    agent_run_ids: list[str]
    llm_used: bool
    llm_calls: int
    llm_total_tokens: int
    llm_errors: list[str]
    outputs: list[dict[str, Any]]


class ResearchItemResponse(ORMResponse):
    id: str
    project_id: str
    asset_id: str | None
    asset_identifier: str | None
    port: int | None
    protocol: str | None
    service: str | None
    product: str | None
    version: str | None
    research_type: str
    title: str
    summary: str
    cve_refs: list[str]
    cwe_refs: list[str]
    severity: str | None
    cvss_score: float | None
    confidence: str
    known_exploitation: str | None
    validation_status: str
    source: str | None
    references: list[dict[str, Any]]
    evidence_ids: list[str]
    finding_ids: list[str]
    dedupe_fingerprint: str
    details: dict[str, Any]
    first_seen: datetime
    last_seen: datetime


class ResearchSuiteResponse(BaseModel):
    project_id: str
    status: str
    agents: list[str]
    agent_run_ids: list[str]
    llm_used: bool
    llm_calls: int
    llm_total_tokens: int
    llm_errors: list[str]
    outputs: list[dict[str, Any]]
    item_count: int
    item_ids: list[str]
    cve_count: int
    intel_status: str = "ok"
    intel_errors: list[str] = Field(default_factory=list)
    failure_codes: list[str] = Field(default_factory=list)


class ValidationRecordResponse(ORMResponse):
    id: str
    project_id: str
    research_item_id: str
    asset_identifier: str | None
    port: int | None
    protocol: str | None
    service: str | None
    product: str | None
    version: str | None
    validation_method: str
    verdict: str
    confidence: str
    rationale: str
    evidence_ids: list[str]
    finding_ids: list[str]
    job_ids: list[str]
    source: str
    details: dict[str, Any]
    checked_at: datetime
    created_at: datetime
    updated_at: datetime


class ValidationSuiteResponse(BaseModel):
    project_id: str
    status: str
    agents: list[str]
    agent_run_ids: list[str]
    outputs: list[dict[str, Any]]
    research_item_count: int
    record_count: int
    record_ids: list[str]
    confirmed_count: int
    refuted_count: int
    inconclusive_count: int
    needs_review_count: int
    error_count: int
    gaps: list[dict[str, Any]]


class ExploitationRequestCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    validation_record_id: str = Field(min_length=1, max_length=36)
    title: str = Field(min_length=1, max_length=500)
    action: str = Field(min_length=1, max_length=128)
    target: str | None = Field(default=None, max_length=512)
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str | None = Field(default=None, max_length=16)
    parameters: dict[str, Any] = Field(default_factory=dict)
    rationale: str = Field(default="", max_length=4000)
    expected_evidence: str = Field(default="", max_length=4000)
    rollback_plan: str = Field(default="", max_length=4000)
    stop_conditions: str = Field(default="", max_length=4000)
    approval_ttl_minutes: int = Field(default=30, ge=1, le=240)


class ExploitationModeUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["copilot", "auto"]
    confirm: bool = False
    reason: str | None = Field(default=None, max_length=2000)


class ExploitationDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm: bool = False
    reason: str | None = Field(default=None, max_length=2000)


class ExploitationOutcomeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    outcome: Literal["success", "failure", "inconclusive"]
    notes: str = Field(default="", max_length=4000)


class ExploitationRequestResponse(ORMResponse):
    id: str
    project_id: str
    validation_record_id: str
    research_item_id: str
    title: str
    target: str
    port: int | None
    protocol: str | None
    action: str
    parameters: dict[str, Any]
    rationale: str
    expected_evidence: str
    rollback_plan: str
    stop_conditions: str
    requested_by: str
    status: str
    mode: str = "copilot"
    job_id: str | None = None
    poc_plan: dict[str, Any] = Field(default_factory=dict)
    evidence_ids: list[str] = Field(default_factory=list)
    decided_by: str | None
    decided_at: datetime | None
    decision_reason: str | None
    approval_ttl_minutes: int
    expires_at: datetime | None
    self_approved: bool
    scope_snapshot: dict[str, Any]
    validation_snapshot: dict[str, Any]
    outcome: str | None
    outcome_notes: str | None
    outcome_recorded_by: str | None
    outcome_recorded_at: datetime | None
    created_at: datetime
    updated_at: datetime


class IngestResponse(BaseModel):
    evidence_id: str
    report_format: str
    records_total: int
    findings_created: int
    findings_deduplicated: int
    finding_ids: list[str]
    analysis: AnalysisSummaryResponse


class ReconLoopRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_iterations: int = Field(default=3, ge=1, le=10)
    background: bool = False


class LoopStepResponse(ORMResponse):
    id: str
    loop_run_id: str
    iteration: int
    method: str
    target: str
    port: int | None
    protocol: str | None
    outcome: str
    job_id: str | None
    policy_code: str | None
    error: str | None
    llm_reason: str | None
    details: dict[str, Any]
    created_at: datetime


class LoopRunResponse(ORMResponse):
    id: str
    project_id: str
    loop_type: str
    status: str
    stop_reason: str | None
    max_iterations: int
    iterations: int
    requested_by: str
    pending_job_id: str | None
    llm_used: bool
    llm_calls: int
    llm_total_tokens: int
    llm_errors: list[str]
    result_summary: dict[str, Any]
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    updated_at: datetime
    steps: list[LoopStepResponse] = Field(default_factory=list)


class SkillResponse(BaseModel):
    id: str
    version: str | None = None
    title: str | None = None
    description: str | None = None
    applies_to: list[str] = Field(default_factory=list)
    triggers: list[str] = Field(default_factory=list)
    allowed_methods: list[str] = Field(default_factory=list)
    required_evidence: list[str] = Field(default_factory=list)
    approval_notes: str | None = None
    valid: bool = True
    enabled: bool = False
    error: str | None = None


class PlanCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    objective: str | None = Field(default=None, max_length=2000)
    max_tasks: int = Field(default=8, ge=1, le=12)
    allow_recon_loop: bool = False
    background: bool = False
    scheduled_for: datetime | None = None
    orchestration_mode: Literal["standard", "autonomous"] = "standard"


class PlanTaskResponse(ORMResponse):
    id: str
    plan_id: str
    project_id: str
    order_index: int
    task_type: str
    parameters: dict[str, Any]
    depends_on: list[str]
    status: str
    attempt_count: int
    input_summary: dict[str, Any]
    output_summary: dict[str, Any]
    error: str | None
    loop_run_id: str | None
    report_id: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    updated_at: datetime


class PlanResponse(ORMResponse):
    id: str
    project_id: str
    objective: str | None
    status: str
    stop_reason: str | None
    orchestration_mode: str
    workflow_version: str
    finalized_at: datetime | None
    archived_at: datetime | None
    archived_by: str | None
    requested_by: str
    max_tasks: int
    allow_recon_loop: bool
    scheduled_for: datetime | None
    cycle_count: int
    replan_count: int
    max_cycles: int
    max_replans: int
    max_task_retries: int
    require_evidence_validation: bool
    review_acknowledged: bool
    deadline_at: datetime | None
    preflight: dict[str, Any]
    last_decision: dict[str, Any]
    decision_history: list[dict[str, Any]]
    cancel_requested: bool
    claimed_by: str | None
    lease_expires_at: datetime | None
    heartbeat_at: datetime | None
    llm_used: bool
    llm_calls: int
    llm_total_tokens: int
    llm_errors: list[str]
    result_summary: dict[str, Any]
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    updated_at: datetime
    tasks: list[PlanTaskResponse] = Field(default_factory=list)


class PlanCheckpointResponse(ORMResponse):
    id: str
    plan_id: str
    project_id: str
    cycle: int
    node: str
    state: dict[str, Any]
    created_at: datetime


class PlanTaskTypeResponse(BaseModel):
    task_type: str
    agent_id: str | None = None
    description: str
    parameters: dict[str, Any]
    execution_class: str = "passive"
    approval_policy: str = "none"
    requires_operator_approval: bool = False


class ReportCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_type: Literal["technical", "executive", "attack_surface", "risk", "remediation"]


class ReportApproveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm: bool = False
    note: str | None = Field(default=None, max_length=2000)


class ReportPublishRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm: bool = False
    acknowledge_unverified: bool = False


class ReportResponse(ORMResponse):
    id: str
    project_id: str
    report_type: str
    title: str
    status: str
    markdown_content: str
    structured_data: dict[str, Any]
    flagged_finding_ids: list[str]
    generated_by: str
    approved_by: str | None
    approved_at: datetime | None
    approval_note: str | None
    published_by: str | None
    published_at: datetime | None
    created_at: datetime
    updated_at: datetime


class ExploitArtifactQuarantineRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=8, max_length=2048)
    filename: str | None = Field(default=None, max_length=255)
    cve_id: str | None = Field(default=None, max_length=32)
    note: str = Field(default="", max_length=1000)
    project_id: str | None = Field(default=None, max_length=64)


class ExploitArtifactDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approve: bool
    note: str = Field(default="", max_length=2000)
    project_id: str | None = Field(default=None, max_length=64)


class ExploitArtifactExecuteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(min_length=1, max_length=64)
    target: str = Field(min_length=1, max_length=255)
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str = Field(default="tcp", max_length=16)
    confirm: bool = False
    timeout_seconds: float = Field(default=60.0, ge=5.0, le=300.0)
    command: str = Field(default="id", max_length=500)


class LabCommandRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str = Field(min_length=1, max_length=255)
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str = Field(default="tcp", max_length=16)
    command: str = Field(min_length=1, max_length=4000)
    confirm: bool = False
    timeout_seconds: float = Field(default=60.0, ge=5.0, le=300.0)
