from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt

from ..config import Settings


class TokenError(Exception):
    """Raised when a JWT is malformed, expired or has the wrong purpose."""


@dataclass(frozen=True)
class AccessClaims:
    user_id: uuid.UUID
    tenant_id: uuid.UUID
    session_id: uuid.UUID
    role: str
    amr: tuple[str, ...]
    expires_at: datetime


@dataclass(frozen=True)
class MfaChallengeClaims:
    user_id: uuid.UUID
    tenant_id: uuid.UUID
    expires_at: datetime


def _encode(settings: Settings, claims: dict[str, Any]) -> str:
    return jwt.encode(
        claims,
        settings.jwt_secret.get_secret_value(),
        algorithm="HS256",
        headers={"typ": "JWT"},
    )


def _base_claims(settings: Settings, token_type: str, now: datetime) -> dict[str, Any]:
    return {
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "jti": str(uuid.uuid4()),
        "token_type": token_type,
    }


def create_access_token(
    settings: Settings,
    *,
    user_id: uuid.UUID,
    tenant_id: uuid.UUID,
    session_id: uuid.UUID,
    role: str,
    amr: tuple[str, ...],
    now: datetime | None = None,
) -> tuple[str, datetime]:
    now = now or datetime.now(UTC)
    expires_at = now + timedelta(minutes=settings.access_token_minutes)
    claims = _base_claims(settings, "access", now)
    claims.update(
        {
            "sub": str(user_id),
            "tenant_id": str(tenant_id),
            "sid": str(session_id),
            "role": role,
            "amr": list(amr),
            "exp": int(expires_at.timestamp()),
        }
    )
    return _encode(settings, claims), expires_at


def decode_access_token(settings: Settings, token: str) -> AccessClaims:
    payload = _decode(settings, token, "access")
    try:
        return AccessClaims(
            user_id=uuid.UUID(payload["sub"]),
            tenant_id=uuid.UUID(payload["tenant_id"]),
            session_id=uuid.UUID(payload["sid"]),
            role=str(payload.get("role", "")),
            amr=tuple(str(item) for item in payload.get("amr", [])),
            expires_at=datetime.fromtimestamp(int(payload["exp"]), tz=UTC),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise TokenError("Malformed token claims") from exc


def create_mfa_challenge_token(
    settings: Settings,
    *,
    user_id: uuid.UUID,
    tenant_id: uuid.UUID,
    now: datetime | None = None,
) -> tuple[str, datetime, int]:
    now = now or datetime.now(UTC)
    expires_at = now + timedelta(minutes=settings.mfa_challenge_minutes)
    claims = _base_claims(settings, "mfa_challenge", now)
    claims.update(
        {
            "sub": str(user_id),
            "tenant_id": str(tenant_id),
            "exp": int(expires_at.timestamp()),
        }
    )
    return _encode(settings, claims), expires_at, settings.mfa_challenge_minutes * 60


def decode_mfa_challenge_token(settings: Settings, token: str) -> MfaChallengeClaims:
    payload = _decode(settings, token, "mfa_challenge")
    try:
        return MfaChallengeClaims(
            user_id=uuid.UUID(payload["sub"]),
            tenant_id=uuid.UUID(payload["tenant_id"]),
            expires_at=datetime.fromtimestamp(int(payload["exp"]), tz=UTC),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise TokenError("Malformed token claims") from exc


def verify_token_purpose(settings: Settings, token: str, expected_type: str) -> dict[str, Any]:
    """Decode a JWT and verify its token_type matches expected_type.

    Returns the decoded payload dict on success.
    Raises TokenError if the token is malformed, expired, or has the wrong purpose.
    """
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret.get_secret_value(),
            algorithms=["HS256"],
            audience=settings.jwt_audience,
            issuer=settings.jwt_issuer,
            options={"require": ["iss", "aud", "sub", "iat", "nbf", "exp", "jti", "token_type"]},
            leeway=5,
        )
    except jwt.PyJWTError as exc:
        raise TokenError("Invalid or expired token") from exc
    if payload.get("token_type") != expected_type:
        raise TokenError("Invalid token purpose")
    return payload


def decode_access_token(settings: Settings, token: str) -> AccessClaims:
    payload = verify_token_purpose(settings, token, "access")
    try:
        return AccessClaims(
            user_id=uuid.UUID(payload["sub"]),
            tenant_id=uuid.UUID(payload["tenant_id"]),
            session_id=uuid.UUID(payload["sid"]),
            role=str(payload.get("role", "")),
            amr=tuple(str(item) for item in payload.get("amr", [])),
            expires_at=datetime.fromtimestamp(int(payload["exp"]), tz=UTC),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise TokenError("Malformed token claims") from exc


def create_mfa_challenge_token(
    settings: Settings,
    *,
    user_id: uuid.UUID,
    tenant_id: uuid.UUID,
    now: datetime | None = None,
) -> tuple[str, datetime, int]:
    now = now or datetime.now(UTC)
    expires_at = now + timedelta(minutes=settings.mfa_challenge_minutes)
    claims = _base_claims(settings, "mfa_challenge", now)
    claims.update(
        {
            "sub": str(user_id),
            "tenant_id": str(tenant_id),
            "exp": int(expires_at.timestamp()),
        }
    )
    return _encode(settings, claims), expires_at, settings.mfa_challenge_minutes * 60


def decode_mfa_challenge_token(settings: Settings, token: str) -> MfaChallengeClaims:
    payload = verify_token_purpose(settings, token, "mfa_challenge")
    try:
        return MfaChallengeClaims(
            user_id=uuid.UUID(payload["sub"]),
            tenant_id=uuid.UUID(payload["tenant_id"]),
            expires_at=datetime.fromtimestamp(int(payload["exp"]), tz=UTC),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise TokenError("Malformed token claims") from exc


def generate_opaque_token() -> str:
    return secrets.token_urlsafe(48)


def generate_tenant_scoped_token(tenant_id: uuid.UUID) -> str:
    """Create an opaque token with a non-secret tenant prefix.

    The prefix lets the API bind the transaction to a tenant before it looks up
    an RLS-protected token row. Only a SHA-256 hash of the full token is stored.
    """

    return f"{tenant_id}.{generate_opaque_token()}"


def tenant_id_from_scoped_token(token: str) -> uuid.UUID | None:
    prefix, separator, secret = token.partition(".")
    if not separator or len(secret) < 32:
        return None
    try:
        return uuid.UUID(prefix)
    except ValueError:
        return None


def hash_opaque_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
