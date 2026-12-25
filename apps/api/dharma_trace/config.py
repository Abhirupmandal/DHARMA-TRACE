from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _decode_key(value: SecretStr, label: str) -> bytes:
    raw = value.get_secret_value()
    try:
        decoded = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{label} must be base64 encoded") from exc
    if len(decoded) != 32:
        raise ValueError(f"{label} must decode to exactly 32 bytes")
    return decoded


class Settings(BaseSettings):
    """Runtime configuration. Secrets are loaded from the environment or .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="DHARMA_",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "DHARMA TRACE API"
    environment: Literal["development", "test", "production"] = "development"
    api_v1_prefix: str = "/api/v1"
    database_url: str = "sqlite+pysqlite:///./dharma-trace-dev.db"
    redis_url: str | None = None

    key_custody_backend: Literal["environment", "kms"] = "environment"
    kms_key_id: str | None = None
    kms_region: str | None = None

    jwt_secret: SecretStr = SecretStr("")
    master_key: SecretStr = SecretStr("")
    mfa_key: SecretStr = SecretStr("")
    checkpoint_key: SecretStr | None = None
    checkpoint_storage_root: str = "./.checkpoints"
    checkpoint_interval_seconds: int = Field(default=3600, ge=1, le=604800)
    alert_webhook_url: str | None = None
    smtp_host: str | None = None
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_from: str | None = None
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_starttls: bool = True
    alert_timeout_seconds: int = Field(default=10, ge=1, le=60)
    jwt_issuer: str = "dharma-trace"
    jwt_audience: str = "dharma-trace-api"

    access_token_minutes: int = Field(default=15, ge=1, le=120)
    refresh_token_days: int = Field(default=7, ge=1, le=60)
    session_absolute_days: int = Field(default=30, ge=1, le=90)
    mfa_challenge_minutes: int = Field(default=5, ge=1, le=15)
    invitation_hours: int = Field(default=72, ge=1, le=336)
    lockout_threshold: int = Field(default=5, ge=3, le=20)
    lockout_minutes: int = Field(default=15, ge=1, le=1440)

    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:3000"])
    allowed_hosts: list[str] = Field(
        default_factory=lambda: ["localhost", "127.0.0.1", "testserver"]
    )
    secure_cookies: bool = False
    rate_limit_enabled: bool = True
    max_request_bytes: int = Field(default=1_048_576, ge=1024, le=10_485_760)
    evidence_max_bytes: int = Field(default=10_485_760, ge=1, le=104_857_600)
    evidence_storage_root: str = "./.evidence-store"
    log_level: str = "INFO"

    @field_validator("jwt_secret")
    @classmethod
    def validate_jwt_secret(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value()) < 32:
            raise ValueError("DHARMA_JWT_SECRET must be at least 32 characters")
        return value

    @field_validator("master_key", "mfa_key")
    @classmethod
    def validate_binary_keys(cls, value: SecretStr, info: object) -> SecretStr:
        field_name = getattr(info, "field_name", "key")
        _decode_key(value, field_name)
        return value

    @field_validator("checkpoint_key")
    @classmethod
    def validate_checkpoint_key(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None or not value.get_secret_value():
            return None
        _decode_key(value, "checkpoint_key")
        return value

    @field_validator("smtp_password")
    @classmethod
    def validate_smtp_password(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None or not value.get_secret_value():
            return None
        return value

    @field_validator("alert_webhook_url")
    @classmethod
    def validate_alert_webhook_url(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        cleaned = value.strip()
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError("DHARMA_ALERT_WEBHOOK_URL must be an http or https URL")
        return cleaned

    @model_validator(mode="after")
    def validate_production(self) -> Settings:
        if self.environment == "production":
            if not self.secure_cookies:
                raise ValueError("DHARMA_SECURE_COOKIES must be true in production")
            if not self.database_url.startswith(("postgresql", "postgres")):
                raise ValueError("Production requires PostgreSQL")
            if any(origin == "*" for origin in self.cors_origins):
                raise ValueError("Wildcard CORS origins are not allowed in production")
        return self

    @property
    def master_key_bytes(self) -> bytes:
        return _decode_key(self.master_key, "master_key")

    @property
    def mfa_key_bytes(self) -> bytes:
        return _decode_key(self.mfa_key, "mfa_key")

    @property
    def checkpoint_key_bytes(self) -> bytes:
        """Signing key for integrity checkpoints.

        Uses ``DHARMA_CHECKPOINT_KEY`` when set. Otherwise derives a dedicated
        32-byte key from the master key, so existing deployments keep working
        while production still gets a separate signing key.
        """
        if self.checkpoint_key is not None and self.checkpoint_key.get_secret_value():
            return _decode_key(self.checkpoint_key, "checkpoint_key")
        return hmac.new(
            self.master_key_bytes,
            b"dharma-trace:checkpoint-signing-key:v1",
            hashlib.sha256,
        ).digest()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
