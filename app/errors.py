"""Shared exception type for API-facing, structured errors."""

from __future__ import annotations

from typing import Any


class AssessmentError(Exception):
    """An error with an HTTP status, a stable code, and a Chinese message."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        details: dict[str, Any] | None = None,
    ):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details or {}
