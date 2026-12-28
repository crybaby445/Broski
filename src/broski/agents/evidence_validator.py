"""Evidence validation agent: flags missing, rejected, or contradictory evidence."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select

from broski.agents.base import AgentContext, AgentExecution, BaseAgent
from broski.db.models import Evidence, utcnow
from broski.domain import findings as findings_service


class EvidenceValidatorAgent(BaseAgent):
    agent_name = "evidence_validator"
    default_skill_id = "evidence-validation"

    def input_summary(self, context: AgentContext) -> dict[str, Any]:
        findings = findings_service.list_findings(
            context.session, project_id=context.project.id
        )
        return {"project_id": context.project.id, "finding_count": len(findings)}

    def execute(self, context: AgentContext) -> AgentExecution:
        findings = findings_service.list_findings(
            context.session, project_id=context.project.id
        )
        all_evidence_ids = {
            evidence_id
            for finding in findings
            for evidence_id in (finding.evidence_ids or [])
        }
        evidence_by_id: dict[str, Evidence] = {}
        if all_evidence_ids:
            rows = context.session.scalars(
                select(Evidence).where(Evidence.id.in_(all_evidence_ids))
            )
            evidence_by_id = {row.id: row for row in rows}

        supported = 0
        needs_review = 0
        unverified = 0
        preserved = 0
        evidence_checked = 0
        evidence_updated = 0

        for finding in findings:
            details = dict(finding.details or {})
            evidence_ids = list(finding.evidence_ids or [])
            existing_rows = [
                evidence_by_id[evidence_id]
                for evidence_id in evidence_ids
                if evidence_id in evidence_by_id
            ]
            missing_ids = [
                evidence_id for evidence_id in evidence_ids if evidence_id not in evidence_by_id
            ]
            evidence_checked += len(existing_rows)

            human_review = details.get("validation_review")
            human_reviewed = isinstance(human_review, dict) and bool(
                human_review.get("actor_id")
            )
            if human_reviewed:
                preserved += 1
                continue

            conflicts = details.get("conflicts")
            conflict_count = len(conflicts) if isinstance(conflicts, list) else 0
            rejected_evidence = any(
                row.validation_status == "rejected" for row in existing_rows
            )
            if not evidence_ids or missing_ids or not existing_rows:
                new_status = "unverified"
                reason = "No valid evidence reference is attached"
            elif rejected_evidence:
                new_status = "needs_review"
                reason = "Referenced evidence was marked rejected"
            elif conflict_count > 0:
                new_status = "needs_review"
                reason = f"Contradictory duplicate records found ({conflict_count})"
            else:
                new_status = "supported"
                reason = "Evidence is present and content-hashed"

            details["validation_agent"] = {
                "status": new_status,
                "reason": reason,
                "evidence_count": len(existing_rows),
                "missing_evidence_ids": missing_ids,
                "conflicts": conflict_count,
            }
            finding.details = details
            finding.validation_status = new_status
            finding.updated_at = utcnow()
            if new_status == "supported":
                supported += 1
            elif new_status == "needs_review":
                needs_review += 1
            else:
                unverified += 1
            context.session.flush()

            desired_evidence_status = (
                "contradictory" if conflict_count > 0 else "supported"
            )
            for row in existing_rows:
                row_human_reviewed = isinstance(row.details, dict) and isinstance(
                    row.details.get("validation_review"), dict
                )
                if row_human_reviewed or row.validation_status in (
                    "verified",
                    "rejected",
                ):
                    continue
                if row.validation_status != desired_evidence_status:
                    row.validation_status = desired_evidence_status
                    evidence_updated += 1
            context.session.flush()

        output = {
            "findings_analyzed": len(findings),
            "supported": supported,
            "needs_review": needs_review,
            "unverified": unverified,
            "preserved_human_review": preserved,
            "evidence_checked": evidence_checked,
            "evidence_updated": evidence_updated,
        }
        return AgentExecution(output_summary=output, status="succeeded")
