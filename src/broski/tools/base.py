"""Shared contracts for tool adapters."""

from __future__ import annotations

import ipaddress
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from broski.core.config import ToolSettings
from broski.core.errors import ValidationError
from broski.db.models import AssessmentProject
from broski.domain.policy import PolicyEngine


class ToolExecutionError(RuntimeError):
    """Raised when a tool adapter cannot complete execution."""


@dataclass(frozen=True)
class AssetObservation:
    identifier: str
    kind: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ServiceObservation:
    port: int
    protocol: str = "tcp"
    name: str | None = None
    product: str | None = None
    version: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class FindingObservation:
    title: str
    description: str
    severity: str
    cwe: str | None = None
    cve_refs: list[str] = field(default_factory=list)
    cvss_score: float | None = None
    asset_identifier: str | None = None
    port: int | None = None
    protocol: str | None = None
    service: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ToolResult:
    summary: dict[str, Any]
    raw_output: bytes
    raw_filename: str
    evidence_kind: str
    assets: list[AssetObservation] = field(default_factory=list)
    services: list[ServiceObservation] = field(default_factory=list)
    findings: list[FindingObservation] = field(default_factory=list)


@dataclass
class ToolContext:
    job_id: str
    project_id: str
    method: str
    target: str
    host: str
    resolved_ips: list[str]
    port: int | None
    protocol: str | None
    parameters: dict[str, Any]
    limits: dict[str, Any]
    workspace: Path
    data_dir: Path
    settings: ToolSettings
    policy_engine: PolicyEngine
    project: AssessmentProject


class ToolAdapter(ABC):
    method: str

    def validate_parameters(self, parameters: dict[str, Any]) -> dict[str, Any]:
        if parameters:
            raise ValidationError(
                f"No parameters are supported for '{self.method}'",
                code="invalid_parameters",
            )
        return {}

    @abstractmethod
    def execute(self, context: ToolContext) -> ToolResult:
        raise NotImplementedError


def target_asset_observation(context: ToolContext) -> AssetObservation:
    try:
        ipaddress.ip_address(context.host)
    except ValueError:
        kind = "domain"
    else:
        kind = "ip"
    return AssetObservation(
        identifier=context.host,
        kind=kind,
        details={"resolved_ips": context.resolved_ips},
    )
