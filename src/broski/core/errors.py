"""Shared error types for API and domain layers."""

from __future__ import annotations

from typing import Any


class BroskiError(Exception):
    def __init__(
        self,
        message: str,
        *,
        code: str = "error",
        status_code: int = 400,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details = details


class NotFoundError(BroskiError):
    def __init__(self, message: str, *, code: str = "not_found") -> None:
        super().__init__(message, code=code, status_code=404)


class ValidationError(BroskiError):
    def __init__(self, message: str, *, code: str = "validation_error") -> None:
        super().__init__(message, code=code, status_code=422)


class ConfirmationRequiredError(BroskiError):
    def __init__(self, action: str) -> None:
        super().__init__(
            f"Explicit confirmation required for {action}",
            code="confirmation_required",
            status_code=400,
        )
