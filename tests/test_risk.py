from __future__ import annotations

from broski.domain.risk import compute_risk


def test_compute_risk_deterministic_scoring() -> None:
    critical = compute_risk(
        severity="critical",
        cvss_score=9.8,
        cve_refs=["CVE-2021-44228"],
        cwe="CWE-502",
        asset_criticality="critical",
        exposure="external",
        business_impact="critical",
        evidence_count=3,
    )
    assert critical.severity_score == 9.8
    assert critical.exploitability_score == 8.86
    assert critical.computed_score == 96.02
    assert critical.computed_priority == "critical"
    assert "Severity 9.8/10" in critical.rationale
    assert "critical." in critical.rationale

    low = compute_risk(severity="low")
    assert low.severity_score == 2.5
    assert low.asset_criticality_score == 4.0
    assert low.business_impact_score == 3.0
    assert low.exposure_score == 6.0
    assert low.evidence_quality_score == 1.0
    assert low.computed_score == 29.25
    assert low.computed_priority == "low"


def test_cve_and_cwe_increase_exploitability() -> None:
    without = compute_risk(severity="high", cvss_score=8.0)
    with_ids = compute_risk(
        severity="high",
        cvss_score=8.0,
        cve_refs=["CVE-2024-0001"],
        cwe="CWE-79",
    )
    assert with_ids.exploitability_score == without.exploitability_score + 2.0
    assert with_ids.computed_score > without.computed_score


def test_severity_fallback_and_explicit_evidence_quality() -> None:
    derived = compute_risk(severity="high", evidence_quality="strong")
    assert derived.severity_score == 8.0
    assert derived.evidence_quality_score == 9.0

    weak = compute_risk(severity="high", evidence_quality="weak")
    assert weak.evidence_quality_score == 3.0
    assert weak.computed_score < derived.computed_score


def test_exposure_and_criticality_affect_priority() -> None:
    internal = compute_risk(
        severity="medium",
        cvss_score=6.5,
        asset_criticality="low",
        exposure="internal",
        business_impact="low",
        evidence_count=1,
    )
    external = compute_risk(
        severity="medium",
        cvss_score=6.5,
        asset_criticality="critical",
        exposure="external",
        business_impact="critical",
        evidence_count=1,
    )
    assert external.computed_score > internal.computed_score
    assert external.computed_priority in ("high", "critical")
    assert internal.computed_priority in ("low", "medium")
