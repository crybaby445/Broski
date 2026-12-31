"""Agent/task registry and capability catalog."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from broski.agents.base import BaseAgent
from broski.agents.contracts import (
    SUPERVISOR_ACTION_SET,
    ActionType,
    AgentBudgetLimits,
    AgentDefinitionSpec,
)
from broski.agents.evidence_validator import EvidenceValidatorAgent
from broski.agents.recon import ReconAgent
from broski.agents.recon_specialists import (
    ContentDiscoveryAgent,
    DnsSubdomainAgent,
    PortServiceAgent,
    ReconCorrelationAgent,
    ReconIntakeAgent,
    ReconQAAgent,
    ReconStrategyAgent,
    WebSurfaceAgent,
)
from broski.agents.research_specialists import (
    ResearchCorrelateAgent,
    ResearchExploitAgent,
    ResearchExposureAgent,
    ResearchIntakeAgent,
    ResearchQAAgent,
    ResearchVulnAgent,
)
from broski.agents.risk_analyst import RiskAnalystAgent
from broski.agents.validation_specialists import (
    ValidationEvidenceAgent,
    ValidationIntakeAgent,
    ValidationPreconditionAgent,
    ValidationQAAgent,
    ValidationStrategyAgent,
)
from broski.agents.vuln_analyst import VulnAnalystAgent
from broski.domain import reports as reports_service


@dataclass(frozen=True)
class AgentSpec:
    agent_id: str
    task_type: str
    description: str
    parameters: dict[str, Any]
    execution_class: str = "passive"
    approval_policy: str = "none"
    requires_operator_approval: bool = False
    factory: Callable[[], BaseAgent] | None = None
    available: bool = True

    def to_task_spec(self) -> dict[str, Any]:
        return {
            "task_type": self.task_type,
            "agent_id": self.agent_id,
            "description": self.description,
            "parameters": dict(self.parameters),
            "execution_class": self.execution_class,
            "approval_policy": self.approval_policy,
            "requires_operator_approval": self.requires_operator_approval,
        }


class AgentRegistry:
    def __init__(self) -> None:
        self._specs: dict[str, AgentSpec] = {}
        self._definitions: dict[str, AgentDefinitionSpec] = {}

    def register(self, spec: AgentSpec) -> None:
        if spec.task_type in self._specs:
            raise ValueError(f"Task type '{spec.task_type}' already registered")
        self._specs[spec.task_type] = spec

    def register_definition(self, definition: AgentDefinitionSpec) -> None:
        if definition.id in self._definitions:
            raise ValueError(f"Agent definition '{definition.id}' already registered")
        self._definitions[definition.id] = definition

    def get_definition(self, definition_id: str) -> AgentDefinitionSpec | None:
        return self._definitions.get(definition_id)

    def agent_definitions(self) -> list[AgentDefinitionSpec]:
        return list(self._definitions.values())

    def get(self, task_type: str) -> AgentSpec | None:
        return self._specs.get(task_type)

    def capabilities(self) -> list[AgentSpec]:
        return list(self._specs.values())

    def task_catalog(self) -> list[dict[str, Any]]:
        return [spec.to_task_spec() for spec in self._specs.values()]

    def available_for_task(self, task_type: str) -> bool:
        spec = self.get(task_type)
        return spec is not None and spec.available


AGENT_REGISTRY = AgentRegistry()
AGENT_REGISTRY.register_definition(
    AgentDefinitionSpec(
        id="bounded_agent",
        display_name="Bounded Agent",
        description=(
            "General bounded agent for opt-in agent runtime tasks. Requests tools only "
            "when a capability is explicitly allowed; default capability is passive "
            "recon through the policy-checked gateway."
        ),
        allowed_capabilities=["recon_passive"],
        allowed_actions=[
            ActionType.REQUEST_TOOL,
            ActionType.UPDATE_CAMPAIGN_STATE,
            ActionType.ASK_HUMAN,
            ActionType.FINISH,
        ],
        allow_delegation=False,
        default_limits=AgentBudgetLimits(
            max_turns=10,
            max_tool_calls=5,
            max_tokens=20000,
            max_runtime_seconds=1800,
            max_child_agents=0,
            max_delegation_depth=0,
            max_concurrent_tasks=1,
        ),
    )
)
AGENT_REGISTRY.register_definition(
    AgentDefinitionSpec(
        id="recon_specialist",
        display_name="Recon Specialist",
        description=(
            "Passive read-only recon specialist: analyzes stored inventory/evidence "
            "and emits a typed recon_summary handoff. No gateway tool execution."
        ),
        allowed_capabilities=["recon_analysis"],
        allowed_actions=[ActionType.SEND_MESSAGE, ActionType.FINISH],
        allow_delegation=False,
        default_limits=AgentBudgetLimits(
            max_turns=3,
            max_tool_calls=0,
            max_tokens=10000,
            max_runtime_seconds=300,
            max_child_agents=0,
            max_delegation_depth=0,
            max_concurrent_tasks=1,
        ),
    )
)
AGENT_REGISTRY.register_definition(
    AgentDefinitionSpec(
        id="research_specialist",
        display_name="Research Specialist",
        description=(
            "Passive research specialist: analyzes recon dossier/knowledge matches "
            "and emits a typed research_items handoff. No gateway tool execution."
        ),
        allowed_capabilities=["research_intelligence"],
        allowed_actions=[ActionType.SEND_MESSAGE, ActionType.FINISH],
        allow_delegation=False,
        default_limits=AgentBudgetLimits(
            max_turns=3,
            max_tool_calls=0,
            max_tokens=10000,
            max_runtime_seconds=300,
            max_child_agents=0,
            max_delegation_depth=0,
            max_concurrent_tasks=1,
        ),
    )
)
_CAPABILITY_AGENT_SPECS: tuple[tuple[str, str, str, list[str], list[ActionType], int], ...] = (
    (
        "recon_agent",
        "Recon Capability Agent",
        (
            "Capability-backed recon agent: passive recon analysis plus optional "
            "gateway tool capabilities (active/consequential actions stay policy- and "
            "approval-gated at the gateway)."
        ),
        [
            "recon_analysis",
            "recon_passive",
            "recon_active",
            "recon_consequential",
        ],
        [
            ActionType.REQUEST_TOOL,
            ActionType.UPDATE_BLACKBOARD,
            ActionType.SEND_MESSAGE,
            ActionType.ASK_HUMAN,
            ActionType.FINISH,
        ],
        3,
    ),
    (
        "analysis_agent",
        "Analysis Capability Agent",
        (
            "Capability-backed analysis agent: vulnerability interpretation, "
            "evidence validation, and risk scoring."
        ),
        ["analysis_findings"],
        [
            ActionType.UPDATE_BLACKBOARD,
            ActionType.SEND_MESSAGE,
            ActionType.ASK_HUMAN,
            ActionType.FINISH,
        ],
        0,
    ),
    (
        "research_agent",
        "Research Capability Agent",
        (
            "Capability-backed research agent: LLM research candidates grounded in "
            "authoritative intel records and cited recon evidence."
        ),
        ["research_intelligence"],
        [
            ActionType.UPDATE_BLACKBOARD,
            ActionType.SEND_MESSAGE,
            ActionType.ASK_HUMAN,
            ActionType.FINISH,
        ],
        0,
    ),
    (
        "validation_agent",
        "Validation Capability Agent",
        ("Capability-backed validation agent: deterministic verdicts and precondition checks."),
        ["validation_evidence"],
        [
            ActionType.UPDATE_BLACKBOARD,
            ActionType.SEND_MESSAGE,
            ActionType.ASK_HUMAN,
            ActionType.FINISH,
        ],
        0,
    ),
    (
        "evidence_agent",
        "Evidence Capability Agent",
        "Capability-backed cross-cutting evidence review/QA agent.",
        ["evidence_review"],
        [
            ActionType.UPDATE_BLACKBOARD,
            ActionType.SEND_MESSAGE,
            ActionType.ASK_HUMAN,
            ActionType.FINISH,
        ],
        0,
    ),
    (
        "exploitation_agent",
        "Exploitation Capability Agent",
        (
            "Capability-backed confirmed-only exploitation sweep agent "
            "(copilot/auto modes unchanged)."
        ),
        ["exploitation_sweep", "autonomous_lab_command"],
        [
            ActionType.UPDATE_BLACKBOARD,
            ActionType.SEND_MESSAGE,
            ActionType.ASK_HUMAN,
            ActionType.FINISH,
        ],
        0,
    ),
    (
        "reporting_agent",
        "Reporting Capability Agent",
        (
            "Capability-backed reporting agent: draft reports only; approval/publish "
            "stays human-gated."
        ),
        ["reporting_draft"],
        [
            ActionType.UPDATE_BLACKBOARD,
            ActionType.SEND_MESSAGE,
            ActionType.ASK_HUMAN,
            ActionType.FINISH,
        ],
        0,
    ),
)
for (
    _cap_agent_id,
    _cap_display_name,
    _cap_description,
    _cap_capabilities,
    _cap_actions,
    _cap_tool_calls,
) in _CAPABILITY_AGENT_SPECS:
    AGENT_REGISTRY.register_definition(
        AgentDefinitionSpec(
            id=_cap_agent_id,
            display_name=_cap_display_name,
            description=_cap_description,
            allowed_capabilities=list(_cap_capabilities),
            allowed_actions=list(_cap_actions),
            allow_delegation=False,
            default_limits=AgentBudgetLimits(
                max_turns=6,
                max_tool_calls=_cap_tool_calls,
                max_tokens=12000,
                max_runtime_seconds=600,
                max_child_agents=0,
                max_delegation_depth=0,
                max_concurrent_tasks=1,
            ),
        )
    )
AGENT_REGISTRY.register_definition(
    AgentDefinitionSpec(
        id="supervisor",
        display_name="Supervisor",
        description=(
            "Coordination-only agent for Minimal Supervisor milestone (M1): delegate, "
            "await results, update campaign state, ask human, finish. No tool access."
        ),
        allowed_capabilities=[],
        allowed_actions=sorted(SUPERVISOR_ACTION_SET, key=lambda action: action.value),
        allow_delegation=True,
        default_limits=AgentBudgetLimits(
            max_turns=10,
            max_tool_calls=0,
            max_tokens=20000,
            max_runtime_seconds=1800,
            max_child_agents=2,
            max_delegation_depth=1,
            max_concurrent_tasks=1,
        ),
    )
)

AGENT_REGISTRY.register(
    AgentSpec(
        agent_id="asset_intelligence",
        task_type="analysis_recon",
        description="Run ReconAgent with the recon-inventory skill.",
        parameters={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        factory=ReconAgent,
    )
)
for _recon_spec in (
    (
        "recon_intake",
        "recon_intake",
        "ReconIntakeAgent",
        "Review authorization, scope roots, and initial recon gaps.",
        ReconIntakeAgent,
    ),
    (
        "recon_dns",
        "recon_dns",
        "DnsSubdomainAgent",
        "Analyze domain assets, DNS coverage, and subdomain discovery leads.",
        DnsSubdomainAgent,
    ),
    (
        "recon_web",
        "recon_web",
        "WebSurfaceAgent",
        "Analyze HTTP/TLS services, endpoints, technologies, and fingerprints.",
        WebSurfaceAgent,
    ),
    (
        "recon_ports",
        "recon_ports",
        "PortServiceAgent",
        "Analyze services, open ports, products, and assets without service coverage.",
        PortServiceAgent,
    ),
    (
        "recon_content",
        "recon_content",
        "ContentDiscoveryAgent",
        "Analyze recorded endpoints, paths, and content discovery sources.",
        ContentDiscoveryAgent,
    ),
    (
        "recon_correlate",
        "recon_correlate",
        "ReconCorrelationAgent",
        "Correlate assets, services, endpoints, technologies, coverage, and gaps.",
        ReconCorrelationAgent,
    ),
    (
        "recon_plan",
        "recon_plan",
        "ReconStrategyAgent",
        "Prioritize next recon actions from deterministic gaps without executing tools.",
        ReconStrategyAgent,
    ),
    (
        "recon_validate",
        "recon_validate",
        "ReconQAAgent",
        "Review recon evidence references, coverage provenance, and asset metadata.",
        ReconQAAgent,
    ),
):
    _agent_id, _task_type, _label, _description, _factory = _recon_spec
    AGENT_REGISTRY.register(
        AgentSpec(
            agent_id=_agent_id,
            task_type=_task_type,
            description=f"{_description} ({_label})",
            parameters={
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
            factory=_factory,
        )
    )

AGENT_REGISTRY.register(
    AgentSpec(
        agent_id="recon_suite",
        task_type="recon_suite",
        description=(
            "Run the passive recon analysis suite (intake, DNS, web, ports, content, "
            "correlation, strategy, QA) over stored inventory/evidence."
        ),
        parameters={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        factory=None,
    )
)

for _research_spec in (
    (
        "research_intake",
        "research_intake",
        "ResearchIntakeAgent",
        "Review recon results and prepare the bounded research dossier.",
        ResearchIntakeAgent,
    ),
    (
        "research_vuln",
        "research_vuln",
        "ResearchVulnAgent",
        "Analyze fingerprints and findings for likely vulnerabilities, CVEs, and CWEs.",
        ResearchVulnAgent,
    ),
    (
        "research_exposure",
        "research_exposure",
        "ResearchExposureAgent",
        "Analyze exposed interfaces, default content, permissive methods, and missing headers.",
        ResearchExposureAgent,
    ),
    (
        "research_exploit",
        "research_exploit",
        "ResearchExploitAgent",
        "Analyze known exploitation context and safe validation preconditions.",
        ResearchExploitAgent,
    ),
    (
        "research_correlate",
        "research_correlate",
        "ResearchCorrelateAgent",
        "Correlate research items with assets, findings, evidence, and research gaps.",
        ResearchCorrelateAgent,
    ),
    (
        "research_validate",
        "research_validate",
        "ResearchQAAgent",
        "Validate research evidence links, references, identifiers, and confidence.",
        ResearchQAAgent,
    ),
):
    (
        _research_agent_id,
        _research_task_type,
        _research_label,
        _research_description,
        _research_factory,
    ) = _research_spec
    AGENT_REGISTRY.register(
        AgentSpec(
            agent_id=_research_agent_id,
            task_type=_research_task_type,
            description=f"{_research_description} ({_research_label})",
            parameters={
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
            factory=_research_factory,
        )
    )

AGENT_REGISTRY.register(
    AgentSpec(
        agent_id="research_suite",
        task_type="research_suite",
        description=(
            "Run the passive research suite (intake, vulnerability/CVE, exposure, "
            "exploitation context, correlation, evidence QA) over stored recon results."
        ),
        parameters={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        factory=None,
    )
)

for _validation_spec in (
    (
        "validation_intake",
        "validation_intake",
        "ValidationIntakeAgent",
        "Build a confirmation queue from research items and validation gaps.",
        ValidationIntakeAgent,
    ),
    (
        "validation_evidence",
        "validation_evidence",
        "ValidationEvidenceAgent",
        "Confirm, refute, or mark inconclusive every research item using captured evidence.",
        ValidationEvidenceAgent,
    ),
    (
        "validation_precondition",
        "validation_precondition",
        "ValidationPreconditionAgent",
        "Verify technical preconditions for validation records.",
        ValidationPreconditionAgent,
    ),
    (
        "validation_qa",
        "validation_qa",
        "ValidationQAAgent",
        "QA validation records for evidence links, rationale, and confidence.",
        ValidationQAAgent,
    ),
    (
        "validation_strategy",
        "validation_strategy",
        "ValidationStrategyAgent",
        "Summarize confirmed/refuted/unconfirmed items and safe next checks.",
        ValidationStrategyAgent,
    ),
):
    (
        _validation_agent_id,
        _validation_task_type,
        _validation_label,
        _validation_description,
        _validation_factory,
    ) = _validation_spec
    AGENT_REGISTRY.register(
        AgentSpec(
            agent_id=_validation_agent_id,
            task_type=_validation_task_type,
            description=f"{_validation_description} ({_validation_label})",
            parameters={
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
            factory=_validation_factory,
        )
    )

AGENT_REGISTRY.register(
    AgentSpec(
        agent_id="validation_suite",
        task_type="validation_suite",
        description=(
            "Run the deterministic validation suite (intake, evidence confirmation, "
            "precondition checks, QA, strategy) over research items."
        ),
        parameters={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        factory=None,
    )
)

AGENT_REGISTRY.register(
    AgentSpec(
        agent_id="exploitation_suite",
        task_type="exploitation_suite",
        description=(
            "Prepare catalog PoC exploitation requests for confirmed validation "
            "results. Copilot mode waits for operator approval; auto mode executes "
            "through the gateway without human intervention."
        ),
        parameters={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        execution_class="active",
        approval_policy="exploitation_request_gate",
        requires_operator_approval=True,
        factory=None,
    )
)
AGENT_REGISTRY.register(
    AgentSpec(
        agent_id="lab_command",
        task_type="lab_command",
        description=(
            "LAB ONLY: execute an operator/planner supplied shell command in a "
            "disposable sandbox when the latest assessment enables lab_allow_llm_poc. "
            "Scope, authorization, resource limits, and audit are enforced."
        ),
        parameters={
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "port": {"type": "integer"},
                "protocol": {"type": "string", "enum": ["tcp", "udp"]},
                "command": {"type": "string"},
                "timeout_seconds": {"type": "number"},
            },
            "required": ["target", "command"],
            "additionalProperties": False,
        },
        execution_class="active",
        approval_policy="exploitation_request_gate",
        requires_operator_approval=True,
        factory=None,
    )
)
AGENT_REGISTRY.register(
    AgentSpec(
        agent_id="vulnerability_analysis",
        task_type="analysis_vuln",
        description="Run VulnAnalystAgent with the vuln-triage skill.",
        parameters={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        factory=VulnAnalystAgent,
    )
)
AGENT_REGISTRY.register(
    AgentSpec(
        agent_id="evidence_validation",
        task_type="analysis_evidence",
        description="Run EvidenceValidatorAgent with the evidence-validation skill.",
        parameters={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        factory=EvidenceValidatorAgent,
    )
)
AGENT_REGISTRY.register(
    AgentSpec(
        agent_id="risk_assessment",
        task_type="analysis_risk",
        description="Run RiskAnalystAgent with the risk-analysis skill.",
        parameters={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        factory=RiskAnalystAgent,
    )
)
AGENT_REGISTRY.register(
    AgentSpec(
        agent_id="recon_loop",
        task_type="recon_loop",
        description=(
            "Run a bounded recon loop. Active task: operator approval is required at "
            "the tool gateway for approval-gated actions; the LLM never self-approves."
        ),
        parameters={
            "type": "object",
            "properties": {"max_iterations": {"type": "integer", "minimum": 1, "maximum": 10}},
            "additionalProperties": False,
        },
        execution_class="active",
        approval_policy="gateway_per_action",
        requires_operator_approval=True,
        factory=None,
    )
)
AGENT_REGISTRY.register(
    AgentSpec(
        agent_id="reporting",
        task_type="report_generate",
        description="Generate a draft report (never approves or publishes).",
        parameters={
            "type": "object",
            "properties": {
                "report_type": {
                    "type": "string",
                    "enum": list(reports_service.REPORT_TYPES),
                }
            },
            "additionalProperties": False,
        },
        factory=None,
    )
)
AGENT_REGISTRY.register(
    AgentSpec(
        agent_id="agent_runtime",
        task_type="agent_loop",
        description=(
            "Run one bounded agent session with validated actions, budgets, termination "
            "evaluation, and no-progress detection. This is the opt-in agent-centric "
            "task type; existing task types are unchanged."
        ),
        parameters={
            "type": "object",
            "properties": {
                "goal": {"type": "string", "minLength": 1, "maxLength": 4000},
                "agent_id": {"type": "string", "minLength": 1, "maxLength": 64},
                "max_turns": {"type": "integer", "minimum": 0, "maximum": 100},
                "max_tool_calls": {"type": "integer", "minimum": 0, "maximum": 100},
                "max_tokens": {"type": "integer", "minimum": 0},
                "max_cost_micros": {"type": "integer", "minimum": 0},
                "max_runtime_seconds": {"type": "integer", "minimum": 0},
                "no_progress_threshold": {"type": "integer", "minimum": 1, "maximum": 20},
                "no_progress_action": {"type": "string", "enum": ["terminate", "pause"]},
            },
            "required": ["goal"],
            "additionalProperties": False,
        },
        execution_class="passive",
        approval_policy="gateway_per_action",
        requires_operator_approval=False,
        factory=None,
    )
)
