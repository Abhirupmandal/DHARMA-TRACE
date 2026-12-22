from __future__ import annotations

import base64

import pytest
from conftest import PASSWORD, register_org
from pydantic import ValidationError

from dharma_trace.config import Settings
from dharma_trace.security.passwords import (
    hash_password,
    validate_password_strength,
    verify_dummy_password,
    verify_password,
)


def test_registration_is_rate_limited(client):
    first = register_org(client)
    assert first.status_code == 201
    for _ in range(4):
        duplicate = register_org(client)
        assert duplicate.status_code == 409
    limited = register_org(client)
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "rate_limit.exceeded"
    assert int(limited.headers["Retry-After"]) >= 1


def test_password_policy_and_hashing():
    validate_password_strength(PASSWORD, email="asha.rao@example.org", full_name="Asha Rao")
    for weak in (
        "short",
        "password1234",
        "aaaaaaaaaaaaaa",
        "Asha-Rao-is-my-password",
        "my.email.asha.rao.is.here",
        "x" * 129,
    ):
        with pytest.raises(Exception) as excinfo:
            validate_password_strength(weak, email="asha.rao@example.org", full_name="Asha Rao")
        assert getattr(excinfo.value, "code", None) == "password.weak"

    hashed = hash_password(PASSWORD)
    assert PASSWORD not in hashed
    assert hashed.startswith("$argon2id$")
    assert verify_password(hashed, PASSWORD) is True
    assert verify_password(hashed, "Wrong-Password-123") is False
    assert verify_password(None, PASSWORD) is False
    verify_dummy_password(PASSWORD)


def test_production_settings_fail_closed():
    key = base64.b64encode(b"k" * 32).decode()
    base = {
        "environment": "production",
        "database_url": "postgresql+psycopg://user:pass@db:5432/dharma",
        "jwt_secret": "production-jwt-secret-with-more-than-32-chars",
        "master_key": key,
        "mfa_key": base64.b64encode(b"m" * 32).decode(),
        "secure_cookies": True,
    }
    valid = Settings(**base)
    assert valid.environment == "production"

    with pytest.raises(ValidationError):
        Settings(**{**base, "secure_cookies": False})
    with pytest.raises(ValidationError):
        Settings(**{**base, "database_url": "sqlite+pysqlite:///prod.db"})
    with pytest.raises(ValidationError):
        Settings(**{**base, "master_key": "not-base64"})
    with pytest.raises(ValidationError):
        Settings(**{**base, "jwt_secret": "too-short"})
