from __future__ import annotations

from typing import Any


class AppError(Exception):
    """An expected error with a stable machine-readable code."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        *,
        details: Any = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details
        self.headers = headers or {}


class AuthError(AppError):
    def __init__(
        self, message: str = "Authentication failed", code: str = "auth.invalid_credentials"
    ) -> None:
        super().__init__(401, code, message, headers={"WWW-Authenticate": "Bearer"})


class ForbiddenError(AppError):
    def __init__(self, message: str = "You do not have permission to perform this action") -> None:
        super().__init__(403, "authz.denied", message)


class NotFoundError(AppError):
    def __init__(self, message: str = "Resource not found") -> None:
        super().__init__(404, "resource.not_found", message)
