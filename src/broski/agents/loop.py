"""Persistent bounded reconnaissance loop.

Safety invariants:
- Every action goes through the existing tool gateway (policy + budgets + approvals).
- Candidates are derived only from authorized project scope and existing inventory.
- LLM can only choose among precomputed candidates; it cannot invent actions/targets.
- Loop is bounded by iteration count, project job budget, and LLM budgets.
- Approval-gated methods pause the loop; resumption requires an approved job or
  explicit resume endpoint and never auto-approves.
- Duplicate actions already present in project jobs are suppressed.
"""

from __future__ import annotations

import ipaddress
import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from broski.agents.json_utils import extract_json
from broski.agents.prompts import LOOP_PLANNER_SYSTEM_PROMPT
from broski.agents.providers.base import LLMMessage, LLMProvider
from broski.agents.providers.budget import BudgetedProvider
from broski.agents.skills import Skill, build_system_prompt, get_skill
from broski.core.config import Settings
from broski.core.errors import BroskiError, ValidationError
from broski.db.models import (
    AgentRun,
    AssessmentProject,
    Job,
    LoopRun,
    ScopeRule,
    Service,
    utcnow,
)
from broski.domain import inventory as inventory_service
from broski.domain import jobs as job_service
from broski.domain import loops as loops_service
from broski.domain import projects as project_service
from broski.domain import recon as recon_service
from broski.domain.assessments import effective_project
from broski.domain.audit import record_audit_event
from broski.domain.policy import ALLOWED_AUTHORIZED_METHODS
from broski.tools import gateway

MAX_LOOP_ITERATIONS = 10
DEFAULT_LOOP_ITERATIONS = 3
_METHOD_RANK = {
    "dns_lookup": 0,
    "subfinder": 1,
    "amass": 2,
    "http_get": 3,
    "http_methods": 3,
    "http_metadata_probe": 4,
    "httpx": 4,
    "whatweb": 5,
    "http_crawl": 6,
    "tls_check": 6,
    "nmap": 7,
    "naabu": 8,
    "dir_enum": 9,
    "ffuf": 10,
    "feroxbuster": 11,
    "gobuster": 12,
    "katana": 13,
    "wpscan": 14,
    "nikto": 15,
    "vuln_scan": 16,
    "nuclei": 17,
}


class LoopStep(BaseModel):
    iteration: int
    method: str
    target: str
    port: int | None = None
    protocol: str | None = None
    outcome: str
    job_id: str | None = None
    policy_code: str | None = None
    error: str | None = None
    llm_reason: str | None = None


class LoopSummary(BaseModel):
    project_id: str
    status: str
    stop_reason: str
    iterations: int
    steps: list[LoopStep] = Field(default_factory=list)
    llm_used: bool = False
    llm_calls: int = 0
    llm_total_tokens: int = 0
    llm_errors: list[str] = Field(default_factory=list)
    agent_run_id: str | None = None
    loop_run_id: str | None = None
    skill_id: str | None = None
    skill_version: str | None = None


@dataclass(frozen=True)
class _Candidate:
    method: str
    target: str
    port: int | None
    protocol: str | None

    def key(self) -> tuple[str, str, int | None, str | None]:
        return (self.method, self.target, self.port, self.protocol)

    def as_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "target": self.target,
            "port": self.port,
            "protocol": self.protocol,
        }


def _is_ip(identifier: str) -> bool:
    try:
        ipaddress.ip_address(identifier)
    except ValueError:
        return False
    return True


def _rule_matches_identifier(rule: ScopeRule, identifier: str) -> bool:
    if rule.target_type == "ip":
        return identifier == rule.target_value
    if rule.target_type == "domain":
        host = identifier.lower().rstrip(".")
        pattern = rule.target_value.lower().rstrip(".")
        if pattern.startswith("*."):
            return host.endswith(pattern[1:])
        return host == pattern
    if rule.target_type == "cidr":
        if not _is_ip(identifier):
            return False
        try:
            return ipaddress.ip_address(identifier) in ipaddress.ip_network(
                rule.target_value, strict=False
            )
        except ValueError:
            return False
    return False


def _job_key(job: Job) -> tuple[str, str, int | None, str | None]:
    return (
        job.method.lower(),
        job.target,
        job.port,
        job.protocol.lower() if job.protocol else None,
    )


_EXTERNAL_BINARY_ATTRS: dict[str, str] = {
    "amass": "amass_path",
    "feroxbuster": "feroxbuster_path",
    "ffuf": "ffuf_path",
    "gobuster": "gobuster_path",
    "httpx": "httpx_path",
    "katana": "katana_path",
    "naabu": "naabu_path",
    "nikto": "nikto_path",
    "nmap": "nmap_path",
    "nuclei": "nuclei_path",
    "subfinder": "subfinder_path",
    "whatweb": "whatweb_path",
    "wpscan": "wpscan_path",
}
_TOOL_READY_CACHE: dict[tuple[str, str], bool] = {}


def _tool_available(method: str, settings: Any) -> bool:
    attr = _EXTERNAL_BINARY_ATTRS.get(method)
    if attr is None:
        return True
    tool_settings = getattr(settings, "tools", settings)
    configured = getattr(tool_settings, attr, None)
    if not isinstance(configured, str) or not configured.strip():
        return False
    resolved = shutil.which(configured) or configured
    cache_key = (method, resolved)
    if cache_key in _TOOL_READY_CACHE:
        return _TOOL_READY_CACHE[cache_key]
    if not Path(resolved).is_file():
        _TOOL_READY_CACHE[cache_key] = False
        return False
    if method == "httpx":
        try:
            probe = subprocess.run(
                [resolved, "-version"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            ready = False
        else:
            combined = (probe.stdout + "\n" + probe.stderr).lower()
            ready = probe.returncode == 0 and "httpx" in combined
        _TOOL_READY_CACHE[cache_key] = ready
        return ready
    _TOOL_READY_CACHE[cache_key] = True
    return True


def _candidate_actions(
    session: Session,
    project: AssessmentProject,
    *,
    settings: Any = None,
) -> list[_Candidate]:
    project = effective_project(project)  # type: ignore[assignment]
    authorization = project.authorization
    if authorization is None:
        return []
    allowed = {method.lower() for method in ALLOWED_AUTHORIZED_METHODS}
    assets = inventory_service.list_assets(session, project_id=project.id)
    services = inventory_service.list_services(session, project_id=project.id)
    jobs = job_service.list_jobs(session, project_id=project.id)
    existing_jobs = {_job_key(job) for job in jobs}
    successful_http = {
        (job.target, job.port)
        for job in jobs
        if job.method == "http_get" and job.status == "succeeded"
    }

    asset_by_id = {asset.id: asset for asset in assets}
    services_by_identifier: dict[str, list[Service]] = {}
    for service in services:
        asset = asset_by_id.get(service.asset_id)
        if asset is not None:
            services_by_identifier.setdefault(asset.identifier, []).append(service)

    allow_rules = [rule for rule in project.scope_rules if rule.action == "allow"]
    targets: dict[str, str] = {asset.identifier: asset.kind for asset in assets}
    for rule in allow_rules:
        if rule.target_type == "ip":
            targets.setdefault(rule.target_value, "ip")
        elif rule.target_type == "domain" and not rule.target_value.startswith("*."):
            targets.setdefault(rule.target_value, "domain")

    candidates: list[_Candidate] = []
    for identifier in sorted(targets):
        matched_rules = [rule for rule in allow_rules if _rule_matches_identifier(rule, identifier)]
        if not matched_rules:
            continue
        permitted_methods: set[str] = set()
        candidate_ports: set[int] = set()
        unrestricted_ports = False
        tcp_allowed = False
        udp_allowed = False
        for rule in matched_rules:
            rule_methods = (
                {method.lower() for method in rule.methods} if rule.methods else set(allowed)
            )
            permitted_methods.update(rule_methods & allowed)
            if rule.ports:
                candidate_ports.update(rule.ports)
            else:
                unrestricted_ports = True
            rule_protocols = (
                {protocol.lower() for protocol in rule.protocols}
                if rule.protocols
                else {"tcp", "udp"}
            )
            if "tcp" in rule_protocols:
                tcp_allowed = True
            if "udp" in rule_protocols:
                udp_allowed = True

        service_ports = {
            service.port: service
            for service in services_by_identifier.get(identifier, [])
            if service.protocol == "tcp"
        }
        candidate_ports.update(service_ports)
        if not candidate_ports and unrestricted_ports:
            if "http_get" in permitted_methods and tcp_allowed:
                candidate_ports.add(80)
            elif "tls_check" in permitted_methods and tcp_allowed:
                candidate_ports.add(443)

        for port in sorted(candidate_ports):
            service_for_port = service_ports.get(port)
            if (
                tcp_allowed
                and "http_metadata_probe" in permitted_methods
                and service_for_port is not None
                and (service_for_port.name or "").lower().startswith("http")
                and (not service_for_port.product or not service_for_port.version)
            ):
                candidate = _Candidate("http_metadata_probe", identifier, port, "tcp")
                if candidate.key() not in existing_jobs:
                    candidates.append(candidate)
            if tcp_allowed and "http_get" in permitted_methods:
                candidate = _Candidate("http_get", identifier, port, "tcp")
                if candidate.key() not in existing_jobs:
                    candidates.append(candidate)
            if tcp_allowed and "http_methods" in permitted_methods:
                candidate = _Candidate("http_methods", identifier, port, "tcp")
                if candidate.key() not in existing_jobs:
                    candidates.append(candidate)
            if tcp_allowed and "httpx" in permitted_methods:
                candidate = _Candidate("httpx", identifier, port, "tcp")
                if candidate.key() not in existing_jobs:
                    candidates.append(candidate)
            if tcp_allowed and "whatweb" in permitted_methods:
                candidate = _Candidate("whatweb", identifier, port, "tcp")
                if candidate.key() not in existing_jobs:
                    candidates.append(candidate)
            if (
                tcp_allowed
                and "http_crawl" in permitted_methods
                and (identifier, port) in successful_http
            ):
                candidate = _Candidate("http_crawl", identifier, port, "tcp")
                if candidate.key() not in existing_jobs:
                    candidates.append(candidate)
            if tcp_allowed and "tls_check" in permitted_methods:
                tls_hint = port in (443, 8443) or (
                    service_for_port is not None
                    and any(
                        token in (service_for_port.name or "").lower()
                        for token in ("ssl", "tls", "https")
                    )
                )
                if tls_hint:
                    candidate = _Candidate("tls_check", identifier, port, "tcp")
                    if candidate.key() not in existing_jobs:
                        candidates.append(candidate)
            if (
                tcp_allowed
                and "dir_enum" in permitted_methods
                and (identifier, port) in successful_http
            ):
                candidate = _Candidate("dir_enum", identifier, port, "tcp")
                if candidate.key() not in existing_jobs:
                    candidates.append(candidate)
            if (
                tcp_allowed
                and "ffuf" in permitted_methods
                and (identifier, port) in successful_http
            ):
                candidate = _Candidate("ffuf", identifier, port, "tcp")
                if candidate.key() not in existing_jobs:
                    candidates.append(candidate)
            for _content_method in ("feroxbuster", "gobuster"):
                if (
                    tcp_allowed
                    and _content_method in permitted_methods
                    and (identifier, port) in successful_http
                ):
                    candidate = _Candidate(_content_method, identifier, port, "tcp")
                    if candidate.key() not in existing_jobs:
                        candidates.append(candidate)
            for _scanner_method in ("wpscan", "nikto"):
                if (
                    tcp_allowed
                    and _scanner_method in permitted_methods
                    and (identifier, port) in successful_http
                ):
                    candidate = _Candidate(_scanner_method, identifier, port, "tcp")
                    if candidate.key() not in existing_jobs:
                        candidates.append(candidate)
            if (
                tcp_allowed
                and "katana" in permitted_methods
                and (identifier, port) in successful_http
            ):
                candidate = _Candidate("katana", identifier, port, "tcp")
                if candidate.key() not in existing_jobs:
                    candidates.append(candidate)
            if (
                tcp_allowed
                and "vuln_scan" in permitted_methods
                and (identifier, port) in successful_http
            ):
                candidate = _Candidate("vuln_scan", identifier, port, "tcp")
                if candidate.key() not in existing_jobs:
                    candidates.append(candidate)
            if (
                tcp_allowed
                and "nuclei" in permitted_methods
                and (identifier, port) in successful_http
            ):
                candidate = _Candidate("nuclei", identifier, port, "tcp")
                if candidate.key() not in existing_jobs:
                    candidates.append(candidate)

        if not _is_ip(identifier) and "dns_lookup" in permitted_methods and udp_allowed:
            candidate = _Candidate("dns_lookup", identifier, None, "udp")
            if candidate.key() not in existing_jobs:
                candidates.append(candidate)
        if not _is_ip(identifier) and "subfinder" in permitted_methods and udp_allowed:
            candidate = _Candidate("subfinder", identifier, None, "udp")
            if candidate.key() not in existing_jobs:
                candidates.append(candidate)
        if not _is_ip(identifier) and "amass" in permitted_methods and udp_allowed:
            candidate = _Candidate("amass", identifier, None, "udp")
            if candidate.key() not in existing_jobs:
                candidates.append(candidate)

        if not service_ports and unrestricted_ports and tcp_allowed and "nmap" in permitted_methods:
            candidate = _Candidate("nmap", identifier, None, "tcp")
            if candidate.key() not in existing_jobs:
                candidates.append(candidate)
        if (
            not service_ports
            and unrestricted_ports
            and tcp_allowed
            and "naabu" in permitted_methods
        ):
            candidate = _Candidate("naabu", identifier, None, "tcp")
            if candidate.key() not in existing_jobs:
                candidates.append(candidate)

    unique: dict[tuple[str, str, int | None, str | None], _Candidate] = {}
    for candidate in candidates:
        unique.setdefault(candidate.key(), candidate)
    ordered = sorted(
        unique.values(),
        key=lambda item: (
            _METHOD_RANK.get(item.method, 99),
            item.target,
            item.port if item.port is not None else 0,
        ),
    )
    if settings is not None:
        ordered = [
            candidate for candidate in ordered if _tool_available(candidate.method, settings)
        ]
    return ordered


def _accumulate_usage(target: dict[str, Any], usage: dict[str, Any]) -> None:
    for key, value in usage.items():
        if isinstance(value, int) and not isinstance(value, bool):
            current = target.get(key)
            target[key] = (current if isinstance(current, int) else 0) + value


def _summary_steps(loop_run: LoopRun) -> list[LoopStep]:
    return [
        LoopStep(
            iteration=step.iteration,
            method=step.method,
            target=step.target,
            port=step.port,
            protocol=step.protocol,
            outcome=step.outcome,
            job_id=step.job_id,
            policy_code=step.policy_code,
            error=step.error,
            llm_reason=step.llm_reason,
        )
        for step in sorted(loop_run.steps, key=lambda item: item.iteration)
    ]


def _add_step(
    session: Session,
    *,
    loop_run: LoopRun,
    actor_id: str,
    iteration: int,
    selected: _Candidate,
    outcome: str,
    job_id: str | None = None,
    policy_code: str | None = None,
    error: str | None = None,
    llm_reason: str | None = None,
) -> None:
    step = loops_service.add_loop_step(
        session,
        loop_run=loop_run,
        iteration=iteration,
        method=selected.method,
        target=selected.target,
        port=selected.port,
        protocol=selected.protocol,
        outcome=outcome,
        job_id=job_id,
        policy_code=policy_code,
        error=error,
        llm_reason=llm_reason,
    )
    if job_id:
        recon_service.link_coverage_to_loop(
            session,
            project_id=loop_run.project_id,
            method=selected.method,
            target=selected.target,
            port=selected.port,
            protocol=selected.protocol,
            loop_run_id=loop_run.id,
            job_id=job_id,
        )
    record_audit_event(
        session,
        actor_id=actor_id,
        action="recon_loop.step",
        entity_type="loop_run",
        entity_id=loop_run.id,
        project_id=loop_run.project_id,
        details=loops_service.loop_step_snapshot(step),
    )
    session.commit()


def _settle_pending_job(
    session: Session,
    *,
    settings: Settings,
    loop_run: LoopRun,
    actor_id: str,
) -> None:
    if not loop_run.pending_job_id:
        return
    job = session.get(Job, loop_run.pending_job_id)
    if job is None:
        for step in loop_run.steps:
            if step.outcome == "awaiting_approval":
                step.outcome = "failed"
                step.error = "Pending job no longer exists"
        loop_run.pending_job_id = None
        loop_run.updated_at = utcnow()
        session.flush()
        session.commit()
        return
    if job.status == "pending_approval":
        raise BroskiError(
            "Loop is still waiting for an approval decision",
            code="approval_pending",
            status_code=409,
            details={"job_id": job.id, "loop_run_id": loop_run.id},
        )
    if job.status == "running":
        raise BroskiError(
            "The loop's linked job is still running",
            code="loop_job_in_progress",
            status_code=409,
            details={"job_id": job.id, "loop_run_id": loop_run.id},
        )
    if job.status == "queued":
        claimed = job_service.claim_job(session, job_id=job.id, actor_id=actor_id)
        job = gateway.execute_job(session, settings=settings, job_id=claimed.id)

    for step in loop_run.steps:
        if step.job_id == job.id and step.outcome == "awaiting_approval":
            step.outcome = job.status
            step.error = job.error
            details = dict(step.details or {})
            details["resumed_job_status"] = job.status
            step.details = details
            record_audit_event(
                session,
                actor_id=actor_id,
                action="recon_loop.step_updated",
                entity_type="loop_run",
                entity_id=loop_run.id,
                project_id=loop_run.project_id,
                details=loops_service.loop_step_snapshot(step),
            )
            break
    loop_run.pending_job_id = None
    loop_run.updated_at = utcnow()
    session.flush()
    session.commit()


def _drive_loop_run(
    session: Session,
    *,
    settings: Settings,
    loop_run: LoopRun,
    actor_id: str,
    provider: LLMProvider | None,
    is_resume: bool,
) -> LoopSummary:
    project = project_service.get_project(session, loop_run.project_id)
    _settle_pending_job(session, settings=settings, loop_run=loop_run, actor_id=actor_id)

    loop_run.status = "running"
    loop_run.stop_reason = None
    loop_run.finished_at = None
    if loop_run.started_at is None:
        loop_run.started_at = utcnow()
    loop_run.updated_at = utcnow()
    session.flush()
    session.commit()

    execution_started = utcnow()
    attempted = {(step.method, step.target, step.port, step.protocol) for step in loop_run.steps}
    llm_errors = list(loop_run.llm_errors or [])
    loop_skill: Skill | None = None
    skill_id_used: str | None = None
    skill_version_used: str | None = None
    try:
        loop_skill = get_skill(settings, "recon-loop-planning")
        skill_id_used = loop_skill.manifest.id
        skill_version_used = loop_skill.manifest.version
    except BroskiError as exc:
        llm_errors.append(f"loop planner skill unavailable: {exc.message}")
    llm_used = loop_run.llm_used
    initial_llm_calls = loop_run.llm_calls
    initial_llm_tokens = loop_run.llm_total_tokens
    remaining_calls = max(0, settings.llm.max_calls_per_analysis - initial_llm_calls)
    remaining_tokens = max(0, settings.llm.max_total_tokens_per_analysis - initial_llm_tokens)
    budgeted: BudgetedProvider | None
    if provider is not None and getattr(provider, "budget_managed", False):
        budgeted = BudgetedProvider(provider)
        llm_available = True
    else:
        budgeted = (
            BudgetedProvider(
                provider,
                max_calls=remaining_calls,
                max_total_tokens=remaining_tokens,
            )
            if provider is not None and remaining_calls > 0 and remaining_tokens > 0
            else None
        )
        llm_available = budgeted is not None
    last_provider: str | None = None
    last_model: str | None = None
    usage_totals: dict[str, Any] = {}
    status: str
    stop_reason: str
    error_text: str | None = None

    project = effective_project(project)  # type: ignore[assignment]
    if project.authorization is None:
        status = "blocked"
        stop_reason = "missing_authorization"
    elif loop_run.iterations >= loop_run.max_iterations:
        status = "max_iterations"
        stop_reason = "max_iterations"
    else:
        while loop_run.iterations < loop_run.max_iterations:
            candidates = [
                candidate
                for candidate in _candidate_actions(session, project, settings=settings)
                if candidate.key() not in attempted
            ]
            if loop_skill is not None and loop_skill.manifest.allowed_methods:
                allowed_skill_methods = {
                    method.lower() for method in loop_skill.manifest.allowed_methods
                }
                candidates = [
                    candidate
                    for candidate in candidates
                    if candidate.method in allowed_skill_methods
                ]
            if not candidates:
                if loop_run.steps and all(
                    step.outcome in ("denied", "error") for step in loop_run.steps
                ):
                    status = "blocked"
                    stop_reason = "all_candidates_denied"
                else:
                    status = "completed"
                    stop_reason = "no_candidates"
                break

            iteration = loop_run.iterations + 1
            selected = candidates[0]
            llm_reason: str | None = None
            if llm_available and budgeted is not None:
                payload = {
                    "gaps": recon_service.derive_recon_gaps(session, project)[:20],
                    "candidates": [
                        {"index": index, **candidate.as_dict()}
                        for index, candidate in enumerate(candidates)
                    ],
                }
                try:
                    response = budgeted.chat(
                        [
                            LLMMessage(
                                role="user",
                                content=json.dumps(payload, sort_keys=True, default=str),
                            )
                        ],
                        system=build_system_prompt(LOOP_PLANNER_SYSTEM_PROMPT, loop_skill),
                        max_tokens=settings.llm.max_tokens,
                    )
                except Exception as exc:
                    llm_errors.append(f"iteration {iteration}: {type(exc).__name__}: {exc}")
                    llm_available = False
                else:
                    parsed = extract_json(response.text)
                    candidate_index = (
                        parsed.get("candidate_index") if isinstance(parsed, dict) else None
                    )
                    if (
                        isinstance(candidate_index, int)
                        and not isinstance(candidate_index, bool)
                        and 0 <= candidate_index < len(candidates)
                    ):
                        selected = candidates[candidate_index]
                        reason = parsed.get("reason") if isinstance(parsed, dict) else None
                        llm_reason = reason if isinstance(reason, str) else None
                        llm_used = True
                        last_provider = response.provider
                        last_model = response.model
                        _accumulate_usage(usage_totals, response.usage)
                    else:
                        llm_errors.append(
                            f"iteration {iteration}: LLM response was not a valid "
                            "candidate selection"
                        )
                        llm_available = False

            attempted.add(selected.key())
            try:
                job = gateway.submit_tool_job(
                    session,
                    settings=settings,
                    actor_id=actor_id,
                    project_id=loop_run.project_id,
                    method=selected.method,
                    target=selected.target,
                    port=selected.port,
                    protocol=selected.protocol,
                    execute_sync=True,
                )
            except BroskiError as exc:
                policy_code = exc.details.get("code") if isinstance(exc.details, dict) else None
                _add_step(
                    session,
                    loop_run=loop_run,
                    actor_id=actor_id,
                    iteration=iteration,
                    selected=selected,
                    outcome="denied" if exc.code == "policy_denied" else "error",
                    policy_code=str(policy_code) if policy_code is not None else exc.code,
                    error=exc.message,
                    llm_reason=llm_reason,
                )
                if policy_code in (
                    "step_budget_exceeded",
                    "runtime_budget_exceeded",
                    "rate_budget_exceeded",
                ):
                    status = "blocked"
                    stop_reason = "budget_exhausted"
                    break
                continue
            except Exception as exc:
                _add_step(
                    session,
                    loop_run=loop_run,
                    actor_id=actor_id,
                    iteration=iteration,
                    selected=selected,
                    outcome="error",
                    error=f"{type(exc).__name__}: {exc}",
                    llm_reason=llm_reason,
                )
                status = "blocked"
                stop_reason = "loop_error"
                error_text = f"{type(exc).__name__}: {exc}"
                break

            if job.status == "pending_approval":
                _add_step(
                    session,
                    loop_run=loop_run,
                    actor_id=actor_id,
                    iteration=iteration,
                    selected=selected,
                    outcome="awaiting_approval",
                    job_id=job.id,
                    llm_reason=llm_reason,
                )
                loop_run.pending_job_id = job.id
                loop_run.updated_at = utcnow()
                session.flush()
                session.commit()
                status = "awaiting_approval"
                stop_reason = "approval_required"
                break

            _add_step(
                session,
                loop_run=loop_run,
                actor_id=actor_id,
                iteration=iteration,
                selected=selected,
                outcome=job.status,
                job_id=job.id,
                error=job.error,
                llm_reason=llm_reason,
            )
        else:
            status = "max_iterations"
            stop_reason = "max_iterations"
            if loop_run.steps and all(
                step.outcome in ("denied", "error") for step in loop_run.steps
            ):
                status = "blocked"
                stop_reason = "all_candidates_denied"

    if budgeted is not None:
        loop_run.llm_calls = initial_llm_calls + budgeted.calls
        loop_run.llm_total_tokens = initial_llm_tokens + budgeted.total_tokens
    else:
        loop_run.llm_calls = initial_llm_calls
        loop_run.llm_total_tokens = initial_llm_tokens
    loop_run.llm_used = llm_used
    loop_run.llm_errors = llm_errors
    loop_run.status = status
    loop_run.stop_reason = stop_reason
    if error_text is not None:
        loop_run.error = error_text
    loop_run.updated_at = utcnow()
    loop_run.finished_at = utcnow() if status != "awaiting_approval" else None
    session.flush()

    steps_out = _summary_steps(loop_run)
    finished_at = utcnow()
    output_summary: dict[str, Any] = {
        "status": status,
        "stop_reason": stop_reason,
        "iterations": loop_run.iterations,
        "steps": [step.model_dump() for step in steps_out],
        "llm_used": loop_run.llm_used,
        "llm_calls": loop_run.llm_calls,
        "llm_total_tokens": loop_run.llm_total_tokens,
        "llm_errors": loop_run.llm_errors,
        "skill_id": skill_id_used,
        "skill_version": skill_version_used,
    }
    run_row = AgentRun(
        project_id=loop_run.project_id,
        agent_name="recon_loop",
        status="succeeded" if status == "completed" else "partial",
        input_summary={
            "project_id": loop_run.project_id,
            "loop_run_id": loop_run.id,
            "resume": is_resume,
            "max_iterations": loop_run.max_iterations,
        },
        output_summary=output_summary,
        provider=last_provider,
        model=last_model,
        skill_id=skill_id_used,
        skill_version=skill_version_used,
        usage={
            **usage_totals,
            "llm_calls": loop_run.llm_calls,
            "llm_total_tokens": loop_run.llm_total_tokens,
        },
        error="; ".join(llm_errors) if llm_errors else error_text,
        started_at=execution_started,
        finished_at=finished_at,
    )
    session.add(run_row)
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="agent.run",
        entity_type="agent_run",
        entity_id=run_row.id,
        project_id=loop_run.project_id,
        details={
            "agent_name": "recon_loop",
            "status": run_row.status,
            "skill_id": skill_id_used,
            "skill_version": skill_version_used,
            "provider": last_provider,
            "model": last_model,
            "usage": run_row.usage,
        },
    )
    summary = LoopSummary(
        project_id=loop_run.project_id,
        status=status,
        stop_reason=stop_reason,
        iterations=loop_run.iterations,
        steps=steps_out,
        llm_used=loop_run.llm_used,
        llm_calls=loop_run.llm_calls,
        llm_total_tokens=loop_run.llm_total_tokens,
        llm_errors=list(loop_run.llm_errors or []),
        agent_run_id=run_row.id,
        loop_run_id=loop_run.id,
        skill_id=skill_id_used,
        skill_version=skill_version_used,
    )
    loop_run.result_summary = summary.model_dump()
    loop_run.updated_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="recon_loop.paused" if status == "awaiting_approval" else "recon_loop.completed",
        entity_type="loop_run",
        entity_id=loop_run.id,
        project_id=loop_run.project_id,
        details=summary.model_dump(),
    )
    session.commit()
    return summary


def run_recon_loop(
    session: Session,
    *,
    settings: Settings,
    project_id: str,
    actor_id: str,
    provider: LLMProvider | None = None,
    max_iterations: int = DEFAULT_LOOP_ITERATIONS,
    background: bool = False,
) -> LoopSummary:
    if (
        isinstance(max_iterations, bool)
        or not isinstance(max_iterations, int)
        or not 1 <= max_iterations <= MAX_LOOP_ITERATIONS
    ):
        raise ValidationError(
            f"max_iterations must be between 1 and {MAX_LOOP_ITERATIONS}",
            code="invalid_loop_config",
        )
    project = project_service.get_project(session, project_id)
    if background:
        loop_run = loops_service.create_loop_run(
            session,
            project_id=project.id,
            requested_by=actor_id,
            max_iterations=max_iterations,
            status="queued",
        )
        record_audit_event(
            session,
            actor_id=actor_id,
            action="recon_loop.queued",
            entity_type="loop_run",
            entity_id=loop_run.id,
            project_id=project.id,
            details={
                "max_iterations": max_iterations,
                "background": True,
                "loop_run_id": loop_run.id,
            },
        )
        session.commit()
        return LoopSummary(
            project_id=project.id,
            status="queued",
            stop_reason="queued",
            iterations=0,
            steps=[],
            loop_run_id=loop_run.id,
        )

    loop_run = loops_service.create_loop_run(
        session,
        project_id=project.id,
        requested_by=actor_id,
        max_iterations=max_iterations,
        status="running",
    )
    loop_run.started_at = utcnow()
    session.flush()
    record_audit_event(
        session,
        actor_id=actor_id,
        action="recon_loop.started",
        entity_type="loop_run",
        entity_id=loop_run.id,
        project_id=project.id,
        details={"max_iterations": max_iterations, "loop_run_id": loop_run.id},
    )
    session.commit()
    return _drive_loop_run(
        session,
        settings=settings,
        loop_run=loops_service.get_loop_run(session, loop_run.id),
        actor_id=actor_id,
        provider=provider,
        is_resume=False,
    )


def resume_recon_loop(
    session: Session,
    *,
    settings: Settings,
    loop_run_id: str,
    actor_id: str,
    provider: LLMProvider | None = None,
) -> LoopSummary:
    loop_run = loops_service.get_loop_run(session, loop_run_id)
    if loop_run.status not in ("awaiting_approval", "queued"):
        raise BroskiError(
            "Only loops awaiting approval or queued can be resumed "
            f"(current status: {loop_run.status})",
            code="loop_not_resumable",
            status_code=409,
        )
    _settle_pending_job(session, settings=settings, loop_run=loop_run, actor_id=actor_id)
    record_audit_event(
        session,
        actor_id=actor_id,
        action="recon_loop.resumed",
        entity_type="loop_run",
        entity_id=loop_run.id,
        project_id=loop_run.project_id,
        details={"resumed_by": actor_id, "loop_run_id": loop_run.id},
    )
    session.commit()
    return _drive_loop_run(
        session,
        settings=settings,
        loop_run=loops_service.get_loop_run(session, loop_run.id),
        actor_id=actor_id,
        provider=provider,
        is_resume=True,
    )


def process_queued_loop_run(
    session: Session,
    *,
    settings: Settings,
    loop_run_id: str,
    actor_id: str = "worker",
    provider: LLMProvider | None = None,
) -> LoopSummary:
    loop_run = loops_service.get_loop_run(session, loop_run_id)
    was_resume = loop_run.pending_job_id is not None
    record_audit_event(
        session,
        actor_id=actor_id,
        action="recon_loop.resumed" if was_resume else "recon_loop.started",
        entity_type="loop_run",
        entity_id=loop_run.id,
        project_id=loop_run.project_id,
        details={"loop_run_id": loop_run.id},
    )
    session.commit()
    return _drive_loop_run(
        session,
        settings=settings,
        loop_run=loop_run,
        actor_id=actor_id,
        provider=provider,
        is_resume=was_resume,
    )
