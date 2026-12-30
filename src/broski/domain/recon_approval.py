"""Recon/scanner approval-policy constants and normalization."""

from __future__ import annotations

from broski.core.errors import ValidationError

RECON_APPROVAL_POLICIES = ("auto", "consequential", "active")
DEFAULT_RECON_APPROVAL_POLICY = "auto"


def normalize_recon_approval_policy(
    value: str | None,
    *,
    default: str = DEFAULT_RECON_APPROVAL_POLICY,
    error_code: str = "invalid_recon_approval_policy",
) -> str:
    normalized = (value or default).strip().lower()
    if normalized not in RECON_APPROVAL_POLICIES:
        raise ValidationError(
            f"recon_approval_policy must be one of {list(RECON_APPROVAL_POLICIES)}",
            code=error_code,
        )
    return normalized
