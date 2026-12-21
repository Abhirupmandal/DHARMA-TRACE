from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from ..errors import AppError

_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)

# Deliberately small starter blocklist. Production deployments should add a
# larger breach-corpus blocklist without changing this interface.
_COMMON_PASSWORDS = frozenset(
    {
        "password1234",
        "passwordpassword",
        "123456789012",
        "qwertyuiop12",
        "letmein12345",
        "administrator",
        "welcome12345",
        "changeme1234",
        "iloveyou1234",
        "dharmatrace12",
    }
)

_DUMMY_HASH = _hasher.hash("dummy-password-used-only-for-timing")


def _normalise(value: str | None) -> str:
    return (value or "").strip().lower()


def validate_password_strength(
    password: str,
    *,
    email: str | None = None,
    full_name: str | None = None,
) -> None:
    """Raise an AppError when a password is too weak for Phase 1 policy."""

    def reject(reason: str) -> None:
        raise AppError(422, "password.weak", reason, details={"field": "password"})

    if len(password) < 12:
        reject("Use at least 12 characters.")
    if len(password) > 128:
        reject("Use no more than 128 characters.")
    lowered = password.lower()
    if lowered in _COMMON_PASSWORDS or len(set(password)) < 5:
        reject("This password is too easy to guess. Use a longer, less repetitive passphrase.")
    local_part = _normalise(email).split("@", 1)[0]
    if len(local_part) >= 4 and local_part in lowered:
        reject("Do not include your email address in your password.")
    for token in _normalise(full_name).replace("-", " ").split():
        if len(token) >= 4 and token in lowered:
            reject("Do not include your name in your password.")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    if not password_hash:
        verify_dummy_password(password)
        return False
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def verify_dummy_password(password: str) -> None:
    """Spend comparable time when an account is unknown to reduce enumeration."""
    try:
        _hasher.verify(_DUMMY_HASH, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        pass


def needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True
