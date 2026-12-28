"""Deterministic risk scoring and prioritization."""

from __future__ import annotations

from dataclasses import dataclass

SEVERITY_SCORES: dict[str, float] = {
    "critical": 9.5,
    "high": 8.0,
    "medium": 5.5,
    "low": 2.5,
    "info": 0.5,
}
CRITICALITY_SCORES: dict[str, float] = {
    "critical": 10.0,
    "high": 8.0,
    "medium": 5.0,
    "low": 2.0,
    "unknown": 4.0,
}
IMPACT_SCORES: dict[str, float] = {
    "critical": 10.0,
    "high": 8.0,
    "medium": 5.0,
    "low": 2.0,
    "unknown": 3.0,
}
EXPOSURE_SCORES: dict[str, float] = {
    "external": 10.0,
    "internal": 5.0,
    "unknown": 6.0,
}
EVIDENCE_QUALITY_SCORES: dict[str, float] = {
    "strong": 9.0,
    "moderate": 6.0,
    "weak": 3.0,
    "none": 1.0,
}
WEIGHTS: dict[str, float] = {
    "severity": 0.35,
    "exploitability": 0.20,
    "asset_criticality": 0.15,
    "business_impact": 0.15,
    "exposure": 0.10,
    "evidence_quality": 0.05,
}


@dataclass(frozen=True)
class RiskComputation:
    severity_score: float
    exploitability_score: float
    asset_criticality_score: float
    business_impact_score: float
    exposure_score: float
    evidence_quality_score: float
    computed_score: float
    computed_priority: str
    rationale: str


def _clamp(value: float, low: float = 0.0, high: float = 10.0) -> float:
    return max(low, min(high, value))


def _mapping_score(value: str | None, mapping: dict[str, float], default: float) -> float:
    if not value:
        return default
    return mapping.get(value.strip().lower(), default)


def _priority_for(score: float) -> str:
    if score >= 85.0:
        return "critical"
    if score >= 70.0:
        return "high"
    if score >= 45.0:
        return "medium"
    if score >= 20.0:
        return "low"
    return "info"


def _evidence_quality(
    explicit: str | None, evidence_count: int
) -> tuple[float, str]:
    if explicit:
        normalized = explicit.strip().lower()
        if normalized in EVIDENCE_QUALITY_SCORES:
            return EVIDENCE_QUALITY_SCORES[normalized], normalized
    if evidence_count <= 0:
        return EVIDENCE_QUALITY_SCORES["none"], "none"
    score = min(9.0, 5.0 + float(evidence_count))
    label = "strong" if score >= 8.0 else "moderate"
    return score, label


def compute_risk(
    *,
    severity: str,
    cvss_score: float | None = None,
    cve_refs: list[str] | None = None,
    cwe: str | None = None,
    asset_criticality: str | None = None,
    exposure: str | None = None,
    business_impact: str | None = None,
    evidence_quality: str | None = None,
    evidence_count: int = 0,
) -> RiskComputation:
    severity_label = severity.strip().lower()
    if cvss_score is not None:
        severity_component = _clamp(float(cvss_score))
    else:
        severity_component = _clamp(SEVERITY_SCORES.get(severity_label, 0.5))

    exploitability_component = _clamp(
        severity_component * 0.7
        + (1.5 if cve_refs else 0.0)
        + (0.5 if cwe else 0.0)
    )
    criticality_component = _mapping_score(
        asset_criticality, CRITICALITY_SCORES, CRITICALITY_SCORES["unknown"]
    )
    impact_component = _mapping_score(
        business_impact, IMPACT_SCORES, IMPACT_SCORES["unknown"]
    )
    exposure_component = _mapping_score(
        exposure, EXPOSURE_SCORES, EXPOSURE_SCORES["unknown"]
    )
    evidence_component, evidence_label = _evidence_quality(evidence_quality, evidence_count)

    weighted = (
        severity_component * WEIGHTS["severity"]
        + exploitability_component * WEIGHTS["exploitability"]
        + criticality_component * WEIGHTS["asset_criticality"]
        + impact_component * WEIGHTS["business_impact"]
        + exposure_component * WEIGHTS["exposure"]
        + evidence_component * WEIGHTS["evidence_quality"]
    )
    computed_score = round(weighted * 10.0, 2)
    priority = _priority_for(computed_score)
    rationale = (
        f"Severity {severity_component:.1f}/10 (weight {WEIGHTS['severity']:.2f}), "
        f"exploitability {exploitability_component:.1f}/10 "
        f"(weight {WEIGHTS['exploitability']:.2f}), "
        f"asset criticality {criticality_component:.1f}/10 "
        f"(weight {WEIGHTS['asset_criticality']:.2f}), "
        f"business impact {impact_component:.1f}/10 "
        f"(weight {WEIGHTS['business_impact']:.2f}), "
        f"exposure {exposure_component:.1f}/10 (weight {WEIGHTS['exposure']:.2f}), "
        f"evidence quality {evidence_component:.1f}/10 ({evidence_label}, "
        f"weight {WEIGHTS['evidence_quality']:.2f}) "
        f"=> {computed_score:.2f}/100 => {priority}."
    )
    return RiskComputation(
        severity_score=round(severity_component, 2),
        exploitability_score=round(exploitability_component, 2),
        asset_criticality_score=round(criticality_component, 2),
        business_impact_score=round(impact_component, 2),
        exposure_score=round(exposure_component, 2),
        evidence_quality_score=round(evidence_component, 2),
        computed_score=computed_score,
        computed_priority=priority,
        rationale=rationale,
    )
