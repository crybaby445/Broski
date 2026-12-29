"""Phase 0 contracts for the agent-centric runtime.

These schemas are deliberately additive and are not wired into the existing plan/loop
execution paths yet. They define the reviewable boundary for actions, capabilities,
budgets, termination outcomes, handoffs, campaign state, and graph-ready provenance.
"""

from __future__ import annotations

import re
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    TypeAdapter,
    field_validator,
    model_validator,
)

from broski.agents.json_utils import extract_json

AGENT_ID_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"
CAPABILITY_ID_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"
GAP_CODE_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"
TOPIC_PATTERN = r"^[a-z][a-z0-9_.:-]{0,127}$"


class ContractModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CapabilityDomain(StrEnum):
    RECON = "recon"
    ANALYSIS = "analysis"
    RESEARCH = "research"
    VALIDATION = "validation"
    EXPLOITATION = "exploitation"
    EVIDENCE = "evidence"
    REPORTING = "reporting"


class ExecutionClass(StrEnum):
    PASSIVE = "passive"
    ACTIVE = "active"


class ApprovalPolicy(StrEnum):
    NONE = "none"
    GATEWAY_PER_ACTION = "gateway_per_action"
    EXPLOITATION_REQUEST_GATE = "exploitation_request_gate"


class ActionType(StrEnum):
    REQUEST_TOOL = "request_tool"
    SEND_MESSAGE = "send_message"
    UPDATE_BLACKBOARD = "update_blackboard"
    UPDATE_CAMPAIGN_STATE = "update_campaign_state"
    DELEGATE = "delegate"
    AWAIT_RESULT = "await_result"
    ASK_HUMAN = "ask_human"
    FINISH = "finish"


class SessionState(StrEnum):
    CREATED = "created"
    THINKING = "thinking"
    ACTING = "acting"
    WAITING_APPROVAL = "waiting_approval"
    WAITING_CHILD = "waiting_child"
    WAITING_MESSAGE = "waiting_message"
    WAITING_HUMAN = "waiting_human"
    COMPLETED = "completed"
    TERMINATED = "terminated"
    BLOCKED = "blocked"
    CANCELLED = "cancelled"
    FAILED = "failed"


class OutcomeStatus(StrEnum):
    COMPLETED = "completed"
    TERMINATED = "terminated"
    BLOCKED = "blocked"
    CANCELLED = "cancelled"
    FAILED = "failed"


class SuspensionReason(StrEnum):
    APPROVAL_REQUIRED = "approval_required"
    NEEDS_HUMAN = "needs_human"
    WAITING_CHILD = "waiting_child"
    WAITING_MESSAGE = "waiting_message"


class OutcomeReason(StrEnum):
    OBJECTIVE_SATISFIED = "objective_satisfied"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    NO_PROGRESS = "no_progress"
    BUDGET_EXHAUSTED = "budget_exhausted"
    SCOPE_REVOKED = "scope_revoked"
    AUTHORIZATION_REVOKED = "authorization_revoked"
    CHILD_LIMIT_EXCEEDED = "child_limit_exceeded"
    DELEGATION_DEPTH_EXCEEDED = "delegation_depth_exceeded"
    DEADLINE_EXCEEDED = "deadline_exceeded"
    TURN_LIMIT_EXCEEDED = "turn_limit_exceeded"
    TOOL_CALL_LIMIT_EXCEEDED = "tool_call_limit_exceeded"
    APPROVAL_DENIED = "approval_denied"
    OPERATOR_CANCELLED = "operator_cancelled"
    EXECUTION_ERROR = "execution_error"


class MessageKind(StrEnum):
    DELEGATE = "delegate"
    RESULT = "result"
    HANDOFF = "handoff"
    QUESTION = "question"
    ANSWER = "answer"
    STATUS = "status"


class HandoffKind(StrEnum):
    RECON_SUMMARY = "recon_summary"
    RESEARCH_ITEMS = "research_items"
    VALIDATION_VERDICTS = "validation_verdicts"
    ANALYSIS_SUMMARY = "analysis_summary"
    EXPLOITATION_CANDIDATES = "exploitation_candidates"
    REPORT_INPUT = "report_input"
    EVIDENCE_SUMMARY = "evidence_summary"


class EntityType(StrEnum):
    ASSET = "asset"
    SERVICE = "service"
    EVIDENCE = "evidence"
    FINDING = "finding"
    RECON_ENDPOINT = "recon_endpoint"
    RECON_COVERAGE = "recon_coverage"
    RECON_LEAD = "recon_lead"
    RESEARCH_ITEM = "research_item"
    VALIDATION_RECORD = "validation_record"
    EXPLOITATION_REQUEST = "exploitation_request"
    REPORT = "report"
    JOB = "job"
    CAMPAIGN = "campaign"
    SESSION = "session"
    ACTION = "action"
    MESSAGE = "message"
    CAPABILITY = "capability"


class RelationType(StrEnum):
    HAS_SERVICE = "has_service"
    HAS_ENDPOINT = "has_endpoint"
    HAS_EVIDENCE = "has_evidence"
    SUPPORTS = "supports"
    CONTRADICTS = "contradicts"
    VALIDATES = "validates"
    CONFIRMED_BY = "confirmed_by"
    EXPLOITS = "exploits"
    DERIVED_FROM = "derived_from"
    REFERENCES = "references"
    RELATED_TO = "related_to"
    TARGETS = "targets"
    PRODUCED_BY = "produced_by"
    DELEGATED_TO = "delegated_to"
    REPORTS_ON = "reports_on"
    MEMBER_OF = "member_of"


SUPERVISOR_ACTION_SET: frozenset[ActionType] = frozenset(
    {
        ActionType.DELEGATE,
        ActionType.AWAIT_RESULT,
        ActionType.UPDATE_CAMPAIGN_STATE,
        ActionType.ASK_HUMAN,
        ActionType.FINISH,
    }
)
CAMPAIGN_STATE_MUTABLE_KEYS: frozenset[str] = frozenset(
    {
        "hypotheses",
        "gaps",
        "completed_capabilities",
        "in_flight",
        "evidence_ids",
        "decisions",
    }
)


class AgentBudgetLimits(ContractModel):
    max_turns: int | None = Field(default=None, ge=0)
    max_tool_calls: int | None = Field(default=None, ge=0)
    max_tokens: int | None = Field(default=None, ge=0)
    max_cost_micros: int | None = Field(default=None, ge=0)
    max_runtime_seconds: int | None = Field(default=None, ge=0)
    max_child_agents: int | None = Field(default=None, ge=0)
    max_delegation_depth: int | None = Field(default=None, ge=0)
    max_concurrent_tasks: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def _validate_child_consistency(self) -> AgentBudgetLimits:
        if self.max_child_agents == 0 and (self.max_delegation_depth or 0) > 0:
            raise ValueError("max_delegation_depth must be 0 when max_child_agents is 0")
        return self


class BudgetUsage(ContractModel):
    turns: int = Field(default=0, ge=0)
    tool_calls: int = Field(default=0, ge=0)
    tokens: int = Field(default=0, ge=0)
    cost_micros: int = Field(default=0, ge=0)
    runtime_seconds: int = Field(default=0, ge=0)
    child_agents: int = Field(default=0, ge=0)


class AgentDefinitionSpec(ContractModel):
    id: str = Field(pattern=AGENT_ID_PATTERN)
    display_name: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=2000)
    allowed_capabilities: list[str] = Field(default_factory=list)
    allowed_actions: list[ActionType] = Field(default_factory=list)
    allow_delegation: bool = False
    skill_id: str | None = Field(default=None, max_length=128)
    default_limits: AgentBudgetLimits = Field(default_factory=AgentBudgetLimits)
    system_prompt_ref: str | None = Field(default=None, max_length=200)

    @field_validator("allowed_capabilities")
    @classmethod
    def _valid_capability_ids(cls, values: list[str]) -> list[str]:
        for value in values:
            if re.fullmatch(CAPABILITY_ID_PATTERN, value) is None:
                raise ValueError(f"invalid capability id: {value!r}")
        return list(dict.fromkeys(values))

    @field_validator("allowed_actions")
    @classmethod
    def _dedupe_actions(cls, values: list[ActionType]) -> list[ActionType]:
        return list(dict.fromkeys(values))

    @model_validator(mode="after")
    def _validate_action_boundaries(self) -> AgentDefinitionSpec:
        if not self.allowed_actions:
            raise ValueError("allowed_actions must not be empty")
        if ActionType.DELEGATE in self.allowed_actions and not self.allow_delegation:
            raise ValueError("allow_delegation must be true when delegate action is allowed")
        if self.allow_delegation and ActionType.DELEGATE not in self.allowed_actions:
            raise ValueError("delegate action must be allowed when allow_delegation is true")
        return self

    @property
    def is_coordination_only(self) -> bool:
        return ActionType.REQUEST_TOOL not in self.allowed_actions


class CapabilityManifest(ContractModel):
    id: str = Field(pattern=CAPABILITY_ID_PATTERN)
    domain: CapabilityDomain
    description: str = Field(min_length=1, max_length=2000)
    execution_class: ExecutionClass = ExecutionClass.PASSIVE
    risk_tier: int = Field(default=0, ge=0, le=5)
    approval_policy: ApprovalPolicy = ApprovalPolicy.NONE
    inputs: list[str] = Field(default_factory=list)
    outputs: list[str] = Field(default_factory=list)
    preconditions: list[str] = Field(default_factory=list)
    tool_methods: list[str] = Field(default_factory=list)
    agent_definition_ids: list[str] = Field(default_factory=list)
    produces_evidence: bool = False
    evidence_kinds: list[str] = Field(default_factory=list)
    progress_signals: list[str] = Field(default_factory=list)

    @field_validator(
        "inputs",
        "outputs",
        "preconditions",
        "tool_methods",
        "agent_definition_ids",
        "evidence_kinds",
        "progress_signals",
    )
    @classmethod
    def _dedupe_lists(cls, values: list[str]) -> list[str]:
        return list(dict.fromkeys(values))

    @model_validator(mode="after")
    def _validate_evidence_contract(self) -> CapabilityManifest:
        if self.evidence_kinds and not self.produces_evidence:
            raise ValueError("evidence_kinds requires produces_evidence=true")
        return self


class EntityRef(ContractModel):
    entity_type: EntityType
    entity_id: str = Field(min_length=1, max_length=128)

    @property
    def key(self) -> str:
        return f"{self.entity_type}:{self.entity_id}"


class EntityLink(ContractModel):
    from_ref: EntityRef
    relation: RelationType
    to_ref: EntityRef
    source_session_id: str | None = Field(default=None, max_length=64)
    evidence_ids: list[str] = Field(default_factory=list)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime | None = None


class _ActionBase(ContractModel):
    reasoning: str | None = Field(default=None, max_length=2000)


class RequestToolAction(_ActionBase):
    action_type: Literal["request_tool"] = "request_tool"
    capability_id: str = Field(pattern=CAPABILITY_ID_PATTERN)
    method: str = Field(min_length=1, max_length=64)
    target: str = Field(min_length=1, max_length=512)
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: Literal["tcp", "udp"] | None = None
    parameters: dict[str, Any] = Field(default_factory=dict)
    rationale: str | None = Field(default=None, max_length=1000)


class SendMessageAction(_ActionBase):
    action_type: Literal["send_message"] = "send_message"
    to_session_id: str | None = Field(default=None, max_length=64)
    to_agent_id: str | None = Field(default=None, max_length=64)
    topic: str | None = Field(default=None, pattern=TOPIC_PATTERN)
    kind: MessageKind = MessageKind.HANDOFF
    payload: dict[str, Any] = Field(default_factory=dict)
    correlation_id: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def _require_recipient(self) -> SendMessageAction:
        if not (self.to_session_id or self.to_agent_id or self.topic):
            raise ValueError("message requires to_session_id, to_agent_id, or topic")
        return self


class UpdateBlackboardAction(_ActionBase):
    action_type: Literal["update_blackboard"] = "update_blackboard"
    namespace: str = Field(pattern=TOPIC_PATTERN)
    key: str = Field(min_length=1, max_length=128)
    value: Any
    expected_version: int | None = Field(default=None, ge=1)


class UpdateCampaignStateAction(_ActionBase):
    action_type: Literal["update_campaign_state"] = "update_campaign_state"
    updates: dict[str, Any] = Field(default_factory=dict)
    expected_version: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def _validate_updates(self) -> UpdateCampaignStateAction:
        if not self.updates:
            raise ValueError("campaign state updates must not be empty")
        unknown = set(self.updates) - CAMPAIGN_STATE_MUTABLE_KEYS
        if unknown:
            raise ValueError(f"campaign state keys are not supervisor-mutable: {sorted(unknown)}")
        return self


class DelegateAction(_ActionBase):
    action_type: Literal["delegate"] = "delegate"
    target_agent_id: str = Field(pattern=AGENT_ID_PATTERN)
    goal: str = Field(min_length=1, max_length=2000)
    context: dict[str, Any] = Field(default_factory=dict)
    budget_grant: AgentBudgetLimits | None = None
    success_criteria: list[str] = Field(default_factory=list)
    correlation_id: str | None = Field(default=None, max_length=64)


class AwaitResultAction(_ActionBase):
    action_type: Literal["await_result"] = "await_result"
    target_session_id: str | None = Field(default=None, max_length=64)
    correlation_id: str | None = Field(default=None, max_length=64)
    timeout_seconds: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def _require_target(self) -> AwaitResultAction:
        if not (self.target_session_id or self.correlation_id):
            raise ValueError("await_result requires target_session_id or correlation_id")
        return self


class AskHumanAction(_ActionBase):
    action_type: Literal["ask_human"] = "ask_human"
    question: str = Field(min_length=1, max_length=4000)
    context: dict[str, Any] = Field(default_factory=dict)
    options: list[str] = Field(default_factory=list)
    blocking: bool = True


class FinishAction(_ActionBase):
    action_type: Literal["finish"] = "finish"
    outcome: Literal["completed", "terminated", "blocked"]
    reason: OutcomeReason
    summary: str = Field(min_length=1, max_length=4000)
    result: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_outcome_reason(self) -> FinishAction:
        if self.outcome == "completed" and self.reason != OutcomeReason.OBJECTIVE_SATISFIED:
            raise ValueError("completed finish must use objective_satisfied reason")
        if self.outcome == "terminated" and self.reason == OutcomeReason.OBJECTIVE_SATISFIED:
            raise ValueError("terminated finish cannot use objective_satisfied reason")
        return self


AgentAction = Annotated[
    RequestToolAction
    | SendMessageAction
    | UpdateBlackboardAction
    | UpdateCampaignStateAction
    | DelegateAction
    | AwaitResultAction
    | AskHumanAction
    | FinishAction,
    Field(discriminator="action_type"),
]
AGENT_ACTION_ADAPTER: TypeAdapter[AgentAction] = TypeAdapter(AgentAction)


def parse_agent_action(raw: str | dict[str, Any]) -> AgentAction:
    """Validate an LLM-proposed action from JSON text or a mapping."""
    parsed: Any = extract_json(raw) if isinstance(raw, str) else raw
    if not isinstance(parsed, dict):
        raise ValueError("agent action must be a JSON object")
    return AGENT_ACTION_ADAPTER.validate_python(parsed)


class AgentMessage(ContractModel):
    campaign_id: str = Field(min_length=1, max_length=64)
    from_session_id: str = Field(min_length=1, max_length=64)
    to_session_id: str | None = Field(default=None, max_length=64)
    to_agent_id: str | None = Field(default=None, max_length=64)
    topic: str | None = Field(default=None, pattern=TOPIC_PATTERN)
    kind: MessageKind = MessageKind.STATUS
    payload: dict[str, Any] = Field(default_factory=dict)
    correlation_id: str | None = Field(default=None, max_length=64)
    parent_message_id: str | None = Field(default=None, max_length=64)
    created_at: datetime | None = None

    @model_validator(mode="after")
    def _require_recipient(self) -> AgentMessage:
        if not (self.to_session_id or self.to_agent_id or self.topic):
            raise ValueError("message requires to_session_id, to_agent_id, or topic")
        return self


class ReconSummaryPayload(ContractModel):
    kind: Literal["recon_summary"] = "recon_summary"
    asset_count: int = Field(default=0, ge=0)
    service_count: int = Field(default=0, ge=0)
    endpoint_count: int = Field(default=0, ge=0)
    coverage_count: int = Field(default=0, ge=0)
    lead_count: int = Field(default=0, ge=0)
    asset_ids: list[str] = Field(default_factory=list)
    service_ids: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    gap_codes: list[str] = Field(default_factory=list)
    summary: str = Field(default="", max_length=4000)


class ResearchItemsPayload(ContractModel):
    kind: Literal["research_items"] = "research_items"
    item_count: int = Field(default=0, ge=0)
    item_ids: list[str] = Field(default_factory=list)
    cve_refs: list[str] = Field(default_factory=list)
    gap_codes: list[str] = Field(default_factory=list)
    summary: str = Field(default="", max_length=4000)


class ValidationVerdictsPayload(ContractModel):
    kind: Literal["validation_verdicts"] = "validation_verdicts"
    record_ids: list[str] = Field(default_factory=list)
    confirmed_ids: list[str] = Field(default_factory=list)
    refuted_ids: list[str] = Field(default_factory=list)
    inconclusive_ids: list[str] = Field(default_factory=list)
    needs_review_ids: list[str] = Field(default_factory=list)
    verdict_counts: dict[str, int] = Field(default_factory=dict)
    summary: str = Field(default="", max_length=4000)


class AnalysisSummaryPayload(ContractModel):
    kind: Literal["analysis_summary"] = "analysis_summary"
    finding_count: int = Field(default=0, ge=0)
    findings_analyzed: int = Field(default=0, ge=0)
    findings_supported: int = Field(default=0, ge=0)
    findings_needs_review: int = Field(default=0, ge=0)
    findings_unverified: int = Field(default=0, ge=0)
    risk_assessments: int = Field(default=0, ge=0)
    priority_counts: dict[str, int] = Field(default_factory=dict)
    finding_ids: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    summary: str = Field(default="", max_length=4000)


class ExploitationCandidatesPayload(ContractModel):
    kind: Literal["exploitation_candidates"] = "exploitation_candidates"
    request_ids: list[str] = Field(default_factory=list)
    pending_count: int = Field(default=0, ge=0)
    approved_count: int = Field(default=0, ge=0)
    completed_count: int = Field(default=0, ge=0)
    summary: str = Field(default="", max_length=4000)


class ReportInputPayload(ContractModel):
    kind: Literal["report_input"] = "report_input"
    report_id: str | None = Field(default=None, max_length=64)
    report_type: str | None = Field(default=None, max_length=64)
    status: str | None = Field(default=None, max_length=64)
    flagged_finding_ids: list[str] = Field(default_factory=list)
    summary: str = Field(default="", max_length=4000)


class EvidenceSummaryPayload(ContractModel):
    kind: Literal["evidence_summary"] = "evidence_summary"
    evidence_ids: list[str] = Field(default_factory=list)
    entity_link_count: int = Field(default=0, ge=0)
    summary: str = Field(default="", max_length=4000)


HandoffPayload = Annotated[
    ReconSummaryPayload
    | ResearchItemsPayload
    | ValidationVerdictsPayload
    | AnalysisSummaryPayload
    | ExploitationCandidatesPayload
    | ReportInputPayload
    | EvidenceSummaryPayload,
    Field(discriminator="kind"),
]
HANDOFF_PAYLOAD_ADAPTER: TypeAdapter[HandoffPayload] = TypeAdapter(HandoffPayload)


def parse_handoff_payload(raw: dict[str, Any]) -> HandoffPayload:
    return HANDOFF_PAYLOAD_ADAPTER.validate_python(raw)


class HandoffEnvelope(ContractModel):
    campaign_id: str = Field(min_length=1, max_length=64)
    from_session_id: str = Field(min_length=1, max_length=64)
    to_session_id: str | None = Field(default=None, max_length=64)
    to_agent_id: str | None = Field(default=None, max_length=64)
    correlation_id: str | None = Field(default=None, max_length=64)
    payload: HandoffPayload
    created_at: datetime | None = None


class CampaignGap(ContractModel):
    code: str = Field(pattern=GAP_CODE_PATTERN)
    description: str = Field(min_length=1, max_length=1000)
    suggested_capability_id: str | None = Field(
        default=None, pattern=CAPABILITY_ID_PATTERN
    )
    source: str | None = Field(default=None, max_length=128)
    count: int = Field(default=0, ge=0)


class Hypothesis(ContractModel):
    id: str = Field(min_length=1, max_length=64)
    text: str = Field(min_length=1, max_length=2000)
    fingerprint: str = Field(min_length=1, max_length=128)
    status: Literal["open", "supported", "refuted"] = "open"
    evidence_ids: list[str] = Field(default_factory=list)
    source_session_id: str | None = Field(default=None, max_length=64)
    updated_at: datetime | None = None


class CapabilityRunRef(ContractModel):
    capability_id: str = Field(pattern=CAPABILITY_ID_PATTERN)
    session_id: str | None = Field(default=None, max_length=64)
    status: Literal[
        "planned", "running", "waiting", "completed", "terminated", "failed", "cancelled"
    ]
    result_summary: str | None = Field(default=None, max_length=2000)


class DecisionRecord(ContractModel):
    decision: str = Field(min_length=1, max_length=64)
    reason: str = Field(default="", max_length=2000)
    capability_id: str | None = Field(default=None, pattern=CAPABILITY_ID_PATTERN)
    session_id: str | None = Field(default=None, max_length=64)
    correlation_id: str | None = Field(default=None, max_length=64)
    created_at: datetime | None = None


class CampaignState(ContractModel):
    campaign_id: str = Field(min_length=1, max_length=64)
    objective: str = Field(min_length=1, max_length=4000)
    success_criteria: list[str] = Field(default_factory=list)
    constraints: dict[str, Any] = Field(default_factory=dict)
    stop_criteria: list[str] = Field(default_factory=list)
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    gaps: list[CampaignGap] = Field(default_factory=list)
    completed_capabilities: list[str] = Field(default_factory=list)
    in_flight: list[CapabilityRunRef] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    decisions: list[DecisionRecord] = Field(default_factory=list)
    budget_usage: BudgetUsage = Field(default_factory=BudgetUsage)
