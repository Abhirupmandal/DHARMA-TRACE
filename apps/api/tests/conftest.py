from __future__ import annotations

import base64
import uuid
from collections.abc import Generator
from pathlib import Path

import pytest
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from alembic import command
from dharma_trace import models  # noqa: F401  (register metadata)
from dharma_trace.config import Settings, get_settings
from dharma_trace.db import Base
from dharma_trace.main import create_app

PASSWORD = "Correct-Horse-Battery-9!"
MFA_MASTER_KEY = base64.b64encode(bytes(range(32))).decode()
MFA_SECRET_KEY = base64.b64encode(bytes(range(32, 64))).decode()


def build_test_settings(tmp_path) -> Settings:
    db_path = (tmp_path / "dharma-test.db").as_posix()
    return Settings(
        environment="test",
        database_url=f"sqlite+pysqlite:///{db_path}",
        jwt_secret="test-jwt-secret-that-is-longer-than-thirty-two-characters",
        master_key=MFA_MASTER_KEY,
        mfa_key=MFA_SECRET_KEY,
        rate_limit_enabled=True,
        secure_cookies=False,
        evidence_storage_root=(tmp_path / "evidence-store").as_posix(),
        checkpoint_storage_root=(tmp_path / "checkpoints").as_posix(),
        evidence_max_bytes=1_048_576,
        cors_origins=["http://localhost:3000"],
        allowed_hosts=["testserver", "localhost"],
        log_level="WARNING",
    )


@pytest.fixture
def settings(tmp_path) -> Settings:
    return build_test_settings(tmp_path)


@pytest.fixture
def app(settings):
    application = create_app(settings)
    Base.metadata.create_all(application.state.engine)
    yield application
    application.state.engine.dispose()


@pytest.fixture
def client(app) -> Generator[TestClient, None, None]:
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def db_session(app) -> Generator[Session, None, None]:
    session = app.state.session_factory()
    try:
        yield session
    finally:
        session.close()


def register_org(
    client: TestClient,
    *,
    slug: str = "alpha-workspace",
    email: str = "asha.rao@example.org",
    owner_name: str = "Asha Rao",
    org_name: str | None = None,
    jurisdiction: str = "IN",
    password: str = PASSWORD,
):
    return client.post(
        "/api/v1/auth/register-organization",
        json={
            "organization_name": org_name or f"{slug.title()} Intelligence",
            "tenant_slug": slug,
            "jurisdiction": jurisdiction,
            "full_name": owner_name,
            "email": email,
            "password": password,
        },
    )


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def csrf_headers(client: TestClient) -> dict[str, str]:
    token = client.cookies.get("dharma_csrf")
    assert token, "CSRF cookie is missing"
    return {"X-CSRF-Token": token}


def run_alembic(tmp_path, monkeypatch, action: str, database_name: str = "migration.db") -> None:
    api_dir = Path(__file__).resolve().parents[1]
    database_url = f"sqlite+pysqlite:///{(tmp_path / database_name).as_posix()}"
    monkeypatch.setenv("DHARMA_DATABASE_URL", database_url)
    monkeypatch.setenv("DHARMA_JWT_SECRET", "migration-test-jwt-secret-longer-than-32-chars")
    monkeypatch.setenv("DHARMA_MASTER_KEY", MFA_MASTER_KEY)
    monkeypatch.setenv("DHARMA_MFA_KEY", MFA_SECRET_KEY)
    get_settings.cache_clear()
    try:
        config = Config(str(api_dir / "alembic.ini"))
        config.set_main_option("script_location", str(api_dir / "alembic"))
        if action == "upgrade":
            command.upgrade(config, "head")
        else:
            command.downgrade(config, "base")
    finally:
        get_settings.cache_clear()


def invite_and_accept(
    app,
    owner_client: TestClient,
    *,
    email: str,
    role: str,
    full_name: str = "New Member",
) -> uuid.UUID:
    invitation = owner_client.post(
        "/api/v1/members/invitations",
        json={"email": email, "role": role},
        headers=csrf_headers(owner_client),
    )
    assert invitation.status_code == 201, invitation.text
    token = invitation.json()["invite_token"]
    with TestClient(app) as invitee:
        accepted = invitee.post(
            "/api/v1/auth/accept-invitation",
            json={"token": token, "full_name": full_name, "password": PASSWORD},
        )
        assert accepted.status_code == 200, accepted.text
    members = owner_client.get("/api/v1/members").json()
    return next(member["user_id"] for member in members if member["email"] == email)
