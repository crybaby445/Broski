"""Capability manifests and catalog derived from gateway tool policy metadata."""

from __future__ import annotations

from dataclasses import dataclass

from broski.agents.contracts import (
    ApprovalPolicy,
    CapabilityDomain,
    CapabilityManifest,
    ExecutionClass,
)
from broski.domain.policy import TOOL_SPECS, RiskTier, ToolSpec
from broski.tools.adapters import get_adapter

_NON_TOOL_CAPABILITIES: tuple[CapabilityManifest, ...] = (
    CapabilityManifest(
        id="recon_analysis",
        domain=CapabilityDomain.RECON,
        description=(
            "Passive read-only analysis of stored recon inventory, endpoints, "
            "coverage, leads, and gaps. Does not execute gateway tools."
        ),
        execution_class=ExecutionClass.PASSIVE,
        risk_tier=0,
        approval_policy=ApprovalPolicy.NONE,
        inputs=["recon_inventory", "endpoints", "coverage", "leads", "evidence"],
        outputs=["recon_summary", "recon_gaps"],
        preconditions=[],
        progress_signals=["new_recon_summary", "resolved_recon_gap"],
    ),
    CapabilityManifest(
        id="analysis_findings",
        domain=CapabilityDomain.ANALYSIS,
        description=(
            "Analyze stored findings/evidence for vulnerability interpretation, "
            "evidence validation, and deterministic risk scoring."
        ),
        execution_class=ExecutionClass.PASSIVE,
        risk_tier=0,
        approval_policy=ApprovalPolicy.NONE,
        inputs=["findings", "evidence"],
        outputs=["finding_interpretations", "risk_assessments"],
        preconditions=["findings_present"],
        progress_signals=["new_finding_interpretation", "new_risk_assessment"],
    ),
    CapabilityManifest(
        id="research_intelligence",
        domain=CapabilityDomain.RESEARCH,
        description=(
            "Correlate recon inventory, fingerprints, findings, and deterministic "
            "knowledge matches into research items and hypotheses."
        ),
        execution_class=ExecutionClass.PASSIVE,
        risk_tier=0,
        approval_policy=ApprovalPolicy.NONE,
        inputs=["recon_inventory", "findings", "evidence"],
        outputs=["research_items"],
        preconditions=["recon_context_present"],
        progress_signals=["new_research_item", "new_evidence_link"],
    ),
    CapabilityManifest(
        id="validation_evidence",
        domain=CapabilityDomain.VALIDATION,
        description=(
            "Determine confirmation, refutation, or inconclusive verdicts for "
            "research items using captured evidence and deterministic rules."
        ),
        execution_class=ExecutionClass.PASSIVE,
        risk_tier=0,
        approval_policy=ApprovalPolicy.NONE,
        inputs=["research_items", "evidence"],
        outputs=["validation_records"],
        preconditions=["research_items_present"],
        progress_signals=["new_validation_verdict", "changed_precondition"],
    ),
    CapabilityManifest(
        id="evidence_review",
        domain=CapabilityDomain.EVIDENCE,
        description=(
            "Cross-cutting evidence review/QA over preserved evidence links and "
            "provenance. Evidence capture itself is an automatic gateway invariant."
        ),
        execution_class=ExecutionClass.PASSIVE,
        risk_tier=0,
        approval_policy=ApprovalPolicy.NONE,
        inputs=["evidence", "findings", "research_items"],
        outputs=["entity_links", "evidence_qa"],
        preconditions=[],
        progress_signals=["new_evidence_link", "resolved_evidence_gap"],
    ),
    CapabilityManifest(
        id="exploitation_sweep",
        domain=CapabilityDomain.EXPLOITATION,
        description=(
            "Confirmed-only exploitation sweep: prepares catalog PoC requests for "
            "confirmed validation records (copilot waits for approval; auto executes "
            "within existing gateway/exploitation gates)."
        ),
        execution_class=ExecutionClass.ACTIVE,
        risk_tier=3,
        approval_policy=ApprovalPolicy.EXPLOITATION_REQUEST_GATE,
        inputs=["confirmed_validation_records"],
        outputs=["exploitation_requests"],
        preconditions=[
            "authorization_present",
            "scope_allow",
            "confirmed_validation_record",
        ],
        produces_evidence=True,
        evidence_kinds=["tool_evidence"],
        progress_signals=["new_exploitation_request", "exploitation_outcome"],
    ),
    CapabilityManifest(
        id="autonomous_lab_command",
        domain=CapabilityDomain.EXPLOITATION,
        description=(
            "LAB ONLY: execute an operator-supplied shell command in a disposable, "
            "resource-limited sandbox when the latest assessment explicitly enables "
            "lab_allow_llm_poc. Scope, authorization, and audit are enforced."
        ),
        execution_class=ExecutionClass.ACTIVE,
        risk_tier=4,
        approval_policy=ApprovalPolicy.EXPLOITATION_REQUEST_GATE,
        inputs=["target", "port", "protocol", "parameters"],
        outputs=["lab_command_evidence"],
        preconditions=[
            "authorization_present",
            "scope_allow",
            "autonomous_lab_enabled",
        ],
        produces_evidence=True,
        evidence_kinds=["lab_command"],
        progress_signals=["lab_command_evidence"],
    ),
    CapabilityManifest(
        id="reporting_draft",
        domain=CapabilityDomain.REPORTING,
        description=(
            "Generate draft reports from stored findings, evidence, research, "
            "validation, and risk data. Publishing remains human-gated."
        ),
        execution_class=ExecutionClass.PASSIVE,
        risk_tier=0,
        approval_policy=ApprovalPolicy.NONE,
        inputs=[
            "findings",
            "evidence",
            "research_items",
            "validation_records",
            "risk_assessments",
        ],
        outputs=["draft_report"],
        preconditions=[],
        progress_signals=["report_created"],
    ),
)


@dataclass(frozen=True)
class CapabilityResolution:
    manifest: CapabilityManifest | None = None
    tool_spec: ToolSpec | None = None
    error_code: str | None = None
    error_message: str | None = None

    @property
    def ok(self) -> bool:
        return self.error_code is None and self.manifest is not None and self.tool_spec is not None


def _tool_manifests() -> list[CapabilityManifest]:
    groups: dict[str, list[tuple[str, ToolSpec]]] = {
        "recon_passive": [],
        "recon_active": [],
        "recon_consequential": [],
        "exploitation_poc": [],
    }
    for method, spec in sorted(TOOL_SPECS.items()):
        if not spec.implemented or get_adapter(method) is None:
            continue
        if method == "exploit_poc":
            groups["exploitation_poc"].append((method, spec))
        elif int(spec.tier) <= int(RiskTier.PASSIVE):
            groups["recon_passive"].append((method, spec))
        elif int(spec.tier) == int(RiskTier.ACTIVE):
            groups["recon_active"].append((method, spec))
        else:
            groups["recon_consequential"].append((method, spec))

    manifests: list[CapabilityManifest] = []
    configs: tuple[tuple[str, CapabilityDomain, ExecutionClass, str, list[str]], ...] = (
        (
            "recon_passive",
            CapabilityDomain.RECON,
            ExecutionClass.PASSIVE,
            "Passive reconnaissance and observation through gateway tools.",
            [],
        ),
        (
            "recon_active",
            CapabilityDomain.RECON,
            ExecutionClass.ACTIVE,
            "Active reconnaissance through gateway tools within authorized scope.",
            [],
        ),
        (
            "recon_consequential",
            CapabilityDomain.RECON,
            ExecutionClass.ACTIVE,
            "Consequential scan actions through the gateway with per-action approval.",
            [],
        ),
        (
            "exploitation_poc",
            CapabilityDomain.EXPLOITATION,
            ExecutionClass.ACTIVE,
            "Confirmed-only catalog and custom HTTP proof-of-concept execution.",
            ["confirmed_validation_record"],
        ),
    )
    for capability_id, domain, execution_class, description, extra_preconditions in configs:
        entries = groups[capability_id]
        if not entries:
            continue
        methods = [method for method, _ in entries]
        specs = [spec for _, spec in entries]
        risk_tier = max(int(spec.tier) for spec in specs)
        requires_approval = any(spec.requires_approval for spec in specs)
        if capability_id == "exploitation_poc":
            approval_policy = ApprovalPolicy.EXPLOITATION_REQUEST_GATE
        elif requires_approval:
            approval_policy = ApprovalPolicy.GATEWAY_PER_ACTION
        else:
            approval_policy = ApprovalPolicy.NONE
        preconditions = ["authorization_present", "scope_allow", *extra_preconditions]
        manifests.append(
            CapabilityManifest(
                id=capability_id,
                domain=domain,
                description=description,
                execution_class=execution_class,
                risk_tier=risk_tier,
                approval_policy=approval_policy,
                inputs=["target", "port", "protocol", "parameters"],
                outputs=["job_observation", "evidence", "inventory_updates"],
                preconditions=preconditions,
                tool_methods=methods,
                produces_evidence=True,
                evidence_kinds=["tool_evidence"],
                progress_signals=[
                    "new_assets",
                    "new_services",
                    "new_findings",
                    "new_endpoints",
                    "new_evidence",
                ],
            )
        )
    return manifests


_CAPABILITY_CACHE: tuple[CapabilityManifest, ...] | None = None


def list_capabilities() -> list[CapabilityManifest]:
    global _CAPABILITY_CACHE
    if _CAPABILITY_CACHE is None:
        _CAPABILITY_CACHE = tuple(_NON_TOOL_CAPABILITIES + tuple(_tool_manifests()))
    return list(_CAPABILITY_CACHE)


def get_capability(capability_id: str) -> CapabilityManifest | None:
    for manifest in list_capabilities():
        if manifest.id == capability_id:
            return manifest
    return None


def capability_for_method(method: str) -> CapabilityManifest | None:
    method_key = method.strip().lower()
    for manifest in list_capabilities():
        if method_key in manifest.tool_methods:
            return manifest
    return None


def resolve_tool_capability(capability_id: str, method: str) -> CapabilityResolution:
    manifest = get_capability(capability_id)
    if manifest is None:
        return CapabilityResolution(
            error_code="unknown_agent_capability",
            error_message=f"Unknown agent capability '{capability_id}'",
        )
    method_key = method.strip().lower()
    if method_key not in manifest.tool_methods:
        return CapabilityResolution(
            manifest=manifest,
            error_code="method_not_in_capability",
            error_message=(f"Method '{method_key}' is not part of capability '{capability_id}'"),
        )
    spec = TOOL_SPECS.get(method_key)
    if spec is None:
        return CapabilityResolution(
            manifest=manifest,
            error_code="unknown_tool_method",
            error_message=f"Unknown tool method '{method_key}'",
        )
    if not spec.implemented:
        return CapabilityResolution(
            manifest=manifest,
            tool_spec=spec,
            error_code="tool_method_not_implemented",
            error_message=f"Tool method '{method_key}' is not implemented",
        )
    if get_adapter(method_key) is None:
        return CapabilityResolution(
            manifest=manifest,
            tool_spec=spec,
            error_code="adapter_unavailable",
            error_message=f"No adapter is registered for method '{method_key}'",
        )
    if int(spec.tier) > manifest.risk_tier:
        return CapabilityResolution(
            manifest=manifest,
            tool_spec=spec,
            error_code="capability_risk_tier_exceeded",
            error_message=(
                f"Method '{method_key}' risk tier {int(spec.tier)} exceeds capability "
                f"risk tier {manifest.risk_tier}"
            ),
        )
    return CapabilityResolution(manifest=manifest, tool_spec=spec)
