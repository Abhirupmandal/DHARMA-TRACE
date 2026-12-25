from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

from conftest import (
    MFA_MASTER_KEY,
    MFA_SECRET_KEY,
    PASSWORD,
    invite_and_accept,
    register_org,
    run_alembic,
)
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import create_engine, inspect

from dharma_trace.db import utcnow
from dharma_trace.models import IntegrityAlert
from dharma_trace.schemas import CheckpointIssueOut, CheckpointVerifyResponse
from dharma_trace.security.rbac import ROLE_PERMISSIONS, Permission, Role
from dharma_trace.services.alerts import raise_checkpoint_alert
from dharma_trace.services.checkpoint_job import run_checkpoint_cycle


def _login(client: TestClient, slug: str, email: str) -> None:
    response = client.post(
        "/api/v1/auth/login",
        json={"tenant_slug": slug, "email": email, "password": PASSWORD},
    )
    assert response.status_code == 200, response.text


def _checkpoint_files(tmp_path: Path, tenant_id: uuid.UUID) -> list[Path]:
    return sorted((tmp_path / "checkpoints" / str(tenant_id)).glob("*.json"))


def test_integrity_alert_permission_matrix():
    assert Permission.INTEGRITY_ALERT_READ in ROLE_PERMISSIONS[Role.OWNER]
    assert Permission.INTEGRITY_ALERT_READ in ROLE_PERMISSIONS[Role.AUDITOR]
    assert Permission.INTEGRITY_ALERT_READ not in ROLE_PERMISSIONS[Role.ADMIN]
    assert Permission.INTEGRITY_ALERT_READ not in ROLE_PERMISSIONS[Role.ANALYST]
    assert Permission.INTEGRITY_ALERT_READ not in ROLE_PERMISSIONS[Role.REVIEWER]


def test_checkpoint_job_creates_checkpoint_and_verifies(client, app, settings, tmp_path):
    assert register_org(client).status_code == 201
    tenant_id = uuid.UUID(client.get("/api/v1/auth/me").json()["tenant"]["id"])

    result = run_checkpoint_cycle(
        app.state.session_factory, settings, app.state.checkpoint_store
    )
    assert result["event"] == "checkpoint_cycle"
    assert result["ok"] is True
    assert len(result["tenants"]) == 1
    entry = result["tenants"][0]
    assert entry["tenant_slug"] == "alpha-workspace"
    assert entry["checkpoint_created"] is True
    assert entry["checkpoint_sequence"] == 1
    assert entry["verify_valid"] is True
    assert entry["issue_codes"] == []
    assert len(_checkpoint_files(tmp_path, tenant_id)) == 1

    listed = client.get("/api/v1/checkpoints").json()["items"]
    assert [item["sequence"] for item in listed] == [1]
    audit = client.get("/api/v1/audit-events").json()["items"]
    assert audit[0]["action"] == "integrity.checkpoint_created"
    assert audit[0]["request_id"].startswith("checkpoint-job-")

    second = run_checkpoint_cycle(
        app.state.session_factory, settings, app.state.checkpoint_store
    )
    assert second["ok"] is True
    assert second["tenants"][0]["checkpoint_sequence"] == 2
    assert client.get("/api/v1/checkpoints/verify").json()["valid"] is True

    missing = run_checkpoint_cycle(
        app.state.session_factory,
        settings,
        app.state.checkpoint_store,
        tenant_slugs=["does-not-exist"],
    )
    assert missing["ok"] is False
    assert missing["tenants"] == [
        {"tenant_slug": "does-not-exist", "ok": False, "error_code": "tenant.not_found"}
    ]


def test_failed_verification_alerts_owners_and_auditors_then_resolves(
    client, app, settings, tmp_path
):
    assert register_org(client).status_code == 201
    owner_id = uuid.UUID(client.get("/api/v1/auth/me").json()["user"]["id"])
    auditor_id = invite_and_accept(app, client, email="auditor@example.org", role="auditor")
    invite_and_accept(app, client, email="admin@example.org", role="admin")
    invite_and_accept(app, client, email="analyst@example.org", role="analyst")
    tenant_id = uuid.UUID(client.get("/api/v1/auth/me").json()["tenant"]["id"])

    first = run_checkpoint_cycle(
        app.state.session_factory, settings, app.state.checkpoint_store
    )
    assert first["ok"] is True
    path = _checkpoint_files(tmp_path, tenant_id)[0]
    original = path.read_text(encoding="utf-8")
    document = json.loads(original)
    document["audit"]["hash"] = "f" * 64
    path.write_text(json.dumps(document), encoding="utf-8")

    failed = run_checkpoint_cycle(
        app.state.session_factory, settings, app.state.checkpoint_store
    )
    assert failed["ok"] is False
    entry = failed["tenants"][0]
    assert entry["checkpoint_created"] is True
    assert entry["verify_valid"] is False
    assert "hash_mismatch" in entry["issue_codes"]
    assert entry["alert_occurrences"] == 1
    assert entry["alert_delivery"]["in_app"] == "stored"
    assert entry["alert_delivery"]["email"] == "skipped"
    assert entry["alert_delivery"]["webhook"] == "skipped"
    alert_id = entry["alert_id"]

    alerts = client.get("/api/v1/integrity-alerts").json()["items"]
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["id"] == alert_id
    assert alert["code"] == "checkpoint_verification_failed"
    assert alert["severity"] == "critical"
    assert alert["resolved_at"] is None
    assert set(alert["recipient_emails"]) == {
        "asha.rao@example.org",
        "auditor@example.org",
    }
    assert set(alert["recipient_user_ids"]) == {str(owner_id), str(auditor_id)}
    assert "hash_mismatch" in alert["details"]["issue_codes"]

    again = run_checkpoint_cycle(
        app.state.session_factory, settings, app.state.checkpoint_store
    )
    assert again["ok"] is False
    assert again["tenants"][0]["alert_id"] == alert_id
    assert again["tenants"][0]["alert_occurrences"] == 2
    assert len(client.get("/api/v1/integrity-alerts").json()["items"]) == 1

    raised = client.get(
        "/api/v1/audit-events", params={"action": "integrity.alert_raised"}
    ).json()["items"]
    assert len(raised) == 1
    assert raised[0]["outcome"] == "failure"
    assert raised[0]["actor_type"] == "system"
    assert raised[0]["details"]["alert_id"] == alert_id
    assert raised[0]["details"]["recipient_count"] == 2
    updated = client.get(
        "/api/v1/audit-events", params={"action": "integrity.alert_updated"}
    ).json()["items"]
    assert len(updated) == 1
    assert updated[0]["details"]["occurrences"] == 2

    with TestClient(app) as auditor:
        _login(auditor, "alpha-workspace", "auditor@example.org")
        allowed = auditor.get("/api/v1/integrity-alerts")
        assert allowed.status_code == 200
        assert [item["id"] for item in allowed.json()["items"]] == [alert_id]

    for email in ("admin@example.org", "analyst@example.org"):
        with TestClient(app) as other:
            _login(other, "alpha-workspace", email)
            denied = other.get("/api/v1/integrity-alerts")
            assert denied.status_code == 403
            assert denied.json()["error"]["code"] == "authz.denied"

    path.write_text(original, encoding="utf-8")
    recovered = run_checkpoint_cycle(
        app.state.session_factory, settings, app.state.checkpoint_store
    )
    assert recovered["ok"] is True
    assert recovered["tenants"][0]["alerts_resolved"] == 1
    resolved = client.get("/api/v1/integrity-alerts").json()["items"]
    assert len(resolved) == 1
    assert resolved[0]["resolved_at"] is not None
    open_only = client.get(
        "/api/v1/integrity-alerts", params={"include_resolved": "false"}
    ).json()["items"]
    assert open_only == []
    resolved_audit = client.get(
        "/api/v1/audit-events", params={"action": "integrity.alert_resolved"}
    ).json()["items"]
    assert len(resolved_audit) == 1


def test_alert_email_and_webhook_delivery(client, app, settings, monkeypatch):
    assert register_org(client).status_code == 201
    invite_and_accept(app, client, email="auditor@example.org", role="auditor")
    invite_and_accept(app, client, email="admin@example.org", role="admin")
    tenant_id = uuid.UUID(client.get("/api/v1/auth/me").json()["tenant"]["id"])
    configured = settings.model_copy(
        update={
            "smtp_host": "smtp.example.test",
            "smtp_port": 2525,
            "smtp_from": "alerts@example.test",
            "smtp_username": "mailer",
            "smtp_password": SecretStr("mailer-secret"),
            "smtp_starttls": False,
            "alert_webhook_url": "https://alerts.example.test/hook",
        }
    )
    verification = CheckpointVerifyResponse(
        valid=False,
        checkpoint_count=1,
        latest_checkpoint_sequence=1,
        latest_checkpoint_hash="a" * 64,
        generated_at=utcnow(),
        issues=[
            CheckpointIssueOut(
                code="hash_mismatch",
                checkpoint_sequence=1,
                evidence_id=None,
                detail="Stored checkpoint hash does not match the document",
            )
        ],
    )

    smtp_events: list[tuple] = []

    class _FakeSMTP:
        def __init__(self, host, port, timeout=None):
            smtp_events.append(("connect", host, port, timeout))

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def starttls(self, context=None):
            smtp_events.append(("starttls", context is not None))

        def login(self, username, password):
            smtp_events.append(("login", username, password))

        def send_message(self, message):
            smtp_events.append(("message", message))

    class _FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def read(self, _size=-1):
            return b"ok"

    posted: list[tuple] = []

    def _fake_urlopen(request, timeout=None):
        posted.append((request.full_url, request.data, timeout))
        return _FakeResponse()

    monkeypatch.setattr("dharma_trace.services.alerts.smtplib.SMTP", _FakeSMTP)
    monkeypatch.setattr(
        "dharma_trace.services.alerts.urllib.request.urlopen", _fake_urlopen
    )

    with app.state.session_factory() as db:
        alert = raise_checkpoint_alert(
            db, configured, tenant_id=tenant_id, verification=verification
        )
        db.commit()
        alert_id = str(alert.id)
        assert alert.delivery["email"] == "sent"
        assert alert.delivery["webhook"] == "sent"
        assert alert.recipient_emails == [
            "asha.rao@example.org",
            "auditor@example.org",
        ]

    message = next(item[1] for item in smtp_events if item[0] == "message")
    assert message["To"] == "asha.rao@example.org, auditor@example.org"
    assert message["From"] == "alerts@example.test"
    assert "hash_mismatch" in message.get_content()
    assert "mailer-secret" not in message.get_content()
    assert ("connect", "smtp.example.test", 2525, 10) in smtp_events
    assert ("login", "mailer", "mailer-secret") in smtp_events
    url, data, timeout = posted[0]
    assert url == "https://alerts.example.test/hook"
    assert timeout == 10
    payload = json.loads(data.decode("utf-8"))
    assert payload["alert_id"] == alert_id
    assert payload["tenant_id"] == str(tenant_id)
    assert payload["details"]["issue_codes"] == ["hash_mismatch"]
    assert "mailer-secret" not in data.decode("utf-8")

    def _broken_smtp(*_args, **_kwargs):
        raise OSError("smtp down")

    def _broken_urlopen(*_args, **_kwargs):
        raise OSError("webhook down")

    monkeypatch.setattr("dharma_trace.services.alerts.smtplib.SMTP", _broken_smtp)
    monkeypatch.setattr(
        "dharma_trace.services.alerts.urllib.request.urlopen", _broken_urlopen
    )
    with app.state.session_factory() as db:
        alert = raise_checkpoint_alert(
            db, configured, tenant_id=tenant_id, verification=verification
        )
        db.commit()
        assert alert.delivery["email"] == "failed"
        assert alert.delivery["webhook"] == "failed"
        assert alert.delivery["in_app"] == "stored"
        assert alert.occurrences == 2
        assert db.get(IntegrityAlert, alert.id) is not None


def test_cli_once_creates_checkpoint(client, app, settings):
    assert register_org(client).status_code == 201
    api_dir = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    env.update(
        {
            "DHARMA_ENVIRONMENT": "test",
            "DHARMA_DATABASE_URL": settings.database_url,
            "DHARMA_JWT_SECRET": (
                "test-jwt-secret-that-is-longer-than-thirty-two-characters"
            ),
            "DHARMA_MASTER_KEY": MFA_MASTER_KEY,
            "DHARMA_MFA_KEY": MFA_SECRET_KEY,
            "DHARMA_CHECKPOINT_KEY": base64.b64encode(
                settings.checkpoint_key_bytes
            ).decode("ascii"),
            "DHARMA_CHECKPOINT_STORAGE_ROOT": settings.checkpoint_storage_root,
            "DHARMA_CHECKPOINT_INTERVAL_SECONDS": "60",
            "DHARMA_SECURE_COOKIES": "false",
            "DHARMA_LOG_LEVEL": "WARNING",
            "DHARMA_SMTP_HOST": "",
            "DHARMA_ALERT_WEBHOOK_URL": "",
        }
    )
    result = subprocess.run(
        [sys.executable, "-m", "dharma_trace.cli", "checkpoints", "run", "--once"],
        cwd=api_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    payload = json.loads(lines[-1])
    assert payload["event"] == "checkpoint_cycle"
    assert payload["ok"] is True
    assert payload["tenants"][0]["checkpoint_created"] is True
    assert client.get("/api/v1/checkpoints").json()["items"][0]["sequence"] == 1
    assert client.get("/api/v1/checkpoints/verify").json()["valid"] is True

    missing = subprocess.run(
        [
            sys.executable,
            "-m",
            "dharma_trace.cli",
            "checkpoints",
            "run",
            "--once",
            "--tenant-slug",
            "unknown-workspace",
        ],
        cwd=api_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing.returncode == 1, missing.stderr + missing.stdout
    missing_payload = json.loads(missing.stdout.strip().splitlines()[-1])
    assert missing_payload["ok"] is False
    assert missing_payload["tenants"][0]["error_code"] == "tenant.not_found"


def test_integrity_alerts_migration_upgrade_and_downgrade(tmp_path, monkeypatch):
    database_name = "alerts-migration.db"
    database_url = f"sqlite+pysqlite:///{(tmp_path / database_name).as_posix()}"
    run_alembic(tmp_path, monkeypatch, "upgrade", database_name=database_name)
    engine = create_engine(database_url)
    try:
        assert "integrity_alerts" in inspect(engine).get_table_names()
    finally:
        engine.dispose()
    run_alembic(tmp_path, monkeypatch, "downgrade", database_name=database_name)
    engine = create_engine(database_url)
    try:
        assert "integrity_alerts" not in inspect(engine).get_table_names()
    finally:
        engine.dispose()
