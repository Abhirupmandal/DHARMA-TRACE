from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import json
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pyotp
from conftest import PASSWORD, csrf_headers, invite_and_accept, register_org
from fastapi.testclient import TestClient

TOOL = Path(__file__).resolve().parents[3] / "tools" / "verify_export.py"


def _load_tool():
    spec = importlib.util.spec_from_file_location("verify_export", TOOL)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _upload(client: TestClient, data: bytes = b"synthetic export evidence") -> dict:
    response = client.post(
        "/api/v1/evidence",
        data={"title": "Export evidence", "content_type": "application/octet-stream"},
        files={"file": ("evidence.bin", data, "application/octet-stream")},
        headers=csrf_headers(client),
    )
    assert response.status_code == 201, response.text
    return response.json()["evidence"]


def _enable_mfa(client: TestClient):
    enrolled = client.post("/api/v1/auth/mfa/enroll", headers=csrf_headers(client))
    assert enrolled.status_code == 200, enrolled.text
    totp = pyotp.TOTP(enrolled.json()["secret"])
    step = int(time.time()) // 30
    activated = client.post(
        "/api/v1/auth/mfa/activate",
        json={"code": totp.at(step * 30)},
        headers=csrf_headers(client),
    )
    assert activated.status_code == 200, activated.text
    return totp, activated.json()["recovery_codes"]


def _fresh_code(totp: pyotp.TOTP) -> str:
    return totp.at((int(time.time()) // 30 + 1) * 30)


def _export(client: TestClient, evidence_id: str, *, code: str, password: str = PASSWORD, reason=None):
    payload: dict = {"password": password, "mfa_code": code}
    if reason is not None:
        payload["reason"] = reason
    return client.post(
        f"/api/v1/evidence/{evidence_id}/export",
        json=payload,
        headers=csrf_headers(client),
    )


def _login(client: TestClient, slug: str, email: str) -> None:
    response = client.post(
        "/api/v1/auth/login",
        json={"tenant_slug": slug, "email": email, "password": PASSWORD},
    )
    assert response.status_code == 200, response.text


def _run_verifier(package_path: Path, *args: str):
    result = subprocess.run(
        [sys.executable, str(TOOL), str(package_path), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.returncode, json.loads(result.stdout)


def _zip_entries(package_bytes: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(package_bytes)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def _write_zip(path: Path, entries: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)


def test_controlled_export_records_custody_and_passes_offline_verifier(
    client, settings, tmp_path
):
    assert register_org(client).status_code == 201
    data = b"synthetic controlled export original"
    evidence = _upload(client, data)
    totp, _ = _enable_mfa(client)
    fresh = _fresh_code(totp)
    response = _export(client, evidence["id"], code=fresh, reason="  court request  ")
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "application/zip"
    assert f"dharma-export-{evidence['id']}.zip" in response.headers["content-disposition"]
    package_hash = response.headers["x-package-sha256"]
    assert len(package_hash) == 64
    assert response.headers["x-evidence-sha256"] == hashlib.sha256(data).hexdigest()

    entries = _zip_entries(response.content)
    assert set(entries) == {"manifest.json", "original.bin"}
    assert entries["original.bin"] == data
    manifest = json.loads(entries["manifest.json"])
    assert manifest["version"] == 1
    assert manifest["evidence"]["id"] == evidence["id"]
    assert manifest["evidence"]["sha256_digest"] == hashlib.sha256(data).hexdigest()
    assert manifest["reason"] == "court request"
    assert manifest["confirmation_method"] == "totp"
    assert manifest["package_hash"] == package_hash
    assert manifest["signing_key_id"] == "export-hmac-sha256-v1"
    assert [event["event_type"] for event in manifest["custody_events"]] == [
        "ingested",
        "exported",
    ]
    exported_event = manifest["custody_events"][-1]
    assert exported_event["details"]["package_id"] == manifest["package_id"]
    assert exported_event["details"]["confirmation_method"] == "totp"
    assert exported_event["details"]["reason"] == "court request"

    custody = client.get(f"/api/v1/evidence/{evidence['id']}/custody").json()["items"]
    assert [item["event_type"] for item in custody] == ["ingested", "exported"]
    assert custody[-1]["event_hash"] == exported_event["event_hash"]
    assert custody[-1]["details"]["package_id"] == manifest["package_id"]
    assert (
        client.get(f"/api/v1/evidence/{evidence['id']}/custody/verify").json()["valid"]
        is True
    )

    audit = client.get("/api/v1/audit-events").json()["items"]
    exported_audit = next(item for item in audit if item["action"] == "evidence.exported")
    assert exported_audit["resource_id"] == evidence["id"]
    assert exported_audit["details"]["package_id"] == manifest["package_id"]
    assert exported_audit["details"]["confirmation_method"] == "totp"
    assert exported_audit["details"]["reason"] == "court request"
    audit_text = json.dumps(exported_audit)
    assert PASSWORD not in audit_text
    assert fresh not in audit_text

    checkpoint = client.post("/api/v1/checkpoints", headers=csrf_headers(client))
    assert checkpoint.status_code == 201, checkpoint.text
    assert client.get("/api/v1/checkpoints/verify").json()["valid"] is True

    package_path = tmp_path / "export.zip"
    package_path.write_bytes(response.content)
    code, report = _run_verifier(package_path)
    assert code == 0, report
    assert report["valid"] is True
    assert report["evidence_id"] == evidence["id"]
    assert report["signature_verified"] is None
    assert report["custody_event_count"] == 2
    assert all(check["ok"] for check in report["checks"])

    key = base64.b64encode(settings.checkpoint_key_bytes).decode("ascii")
    code, report = _run_verifier(package_path, "--key", key)
    assert code == 0, report
    assert report["signature_verified"] is True

    code, report = _run_verifier(
        package_path, "--expect-sha256", hashlib.sha256(data).hexdigest()
    )
    assert code == 0, report
    code, report = _run_verifier(package_path, "--expect-sha256", "0" * 64)
    assert code == 1
    assert "expected_sha256_matches" in {issue["code"] for issue in report["issues"]}


def test_offline_verifier_detects_tampering(client, settings, tmp_path):
    assert register_org(client).status_code == 201
    evidence = _upload(client, b"tamper detection export original")
    _, recovery_codes = _enable_mfa(client)
    response = _export(client, evidence["id"], code=recovery_codes[0])
    assert response.status_code == 200, response.text
    entries = _zip_entries(response.content)
    key = base64.b64encode(settings.checkpoint_key_bytes).decode("ascii")
    tool = _load_tool()

    altered_original = dict(entries)
    altered_original["original.bin"] = entries["original.bin"] + b"!"
    path = tmp_path / "altered-original.zip"
    _write_zip(path, altered_original)
    code, report = _run_verifier(path)
    assert code == 1
    codes = {issue["code"] for issue in report["issues"]}
    assert "original_size_matches" in codes
    assert "original_hash_matches" in codes

    edited_manifest = json.loads(entries["manifest.json"])
    edited_manifest["custody_events"][-1]["details"]["reason"] = "changed"
    edited = dict(entries)
    edited["manifest.json"] = json.dumps(edited_manifest).encode("utf-8")
    path = tmp_path / "edited-manifest.zip"
    _write_zip(path, edited)
    code, report = _run_verifier(path, "--key", key)
    assert code == 1
    codes = {issue["code"] for issue in report["issues"]}
    assert "package_hash_matches" in codes
    assert "custody_chain_invalid" in codes

    # Change an event and recompute the custody chain and package hash. The
    # package is now internally consistent, but the HMAC signature still fails.
    rewritten = json.loads(entries["manifest.json"])
    rewritten["custody_events"][0]["details"]["reason"] = "rewritten"
    previous = "0" * 64
    for event in rewritten["custody_events"]:
        event["prev_hash"] = previous
        event["event_hash"] = tool.compute_custody_event_hash(event)
        previous = event["event_hash"]
    rewritten["custody_head"] = {
        "sequence": rewritten["custody_events"][-1]["sequence"],
        "hash": previous,
    }
    rewritten["package_hash"] = tool.compute_package_hash(rewritten)
    rewritten_entries = dict(entries)
    rewritten_entries["manifest.json"] = json.dumps(rewritten).encode("utf-8")
    path = tmp_path / "rewritten.zip"
    _write_zip(path, rewritten_entries)
    code, report = _run_verifier(path)
    assert code == 0, report
    assert report["signature_verified"] is None
    code, report = _run_verifier(path, "--key", key)
    assert code == 1
    assert "signature_valid" in {issue["code"] for issue in report["issues"]}

    # A broken chain fails even without the signing key.
    broken = json.loads(entries["manifest.json"])
    broken["custody_events"][-1]["details"]["reason"] = "changed"
    broken["package_hash"] = tool.compute_package_hash(broken)
    broken_entries = dict(entries)
    broken_entries["manifest.json"] = json.dumps(broken).encode("utf-8")
    path = tmp_path / "broken-chain.zip"
    _write_zip(path, broken_entries)
    code, report = _run_verifier(path)
    assert code == 1
    assert "custody_chain_invalid" in {issue["code"] for issue in report["issues"]}


def test_export_requires_password_mfa_and_fresh_code(client):
    assert register_org(client).status_code == 201
    evidence = _upload(client)
    no_mfa = _export(client, evidence["id"], code="123456")
    assert no_mfa.status_code == 409
    assert no_mfa.json()["error"]["code"] == "auth.mfa_required"
    denied = client.get(
        "/api/v1/audit-events", params={"action": "evidence.export_denied"}
    ).json()["items"]
    assert len(denied) == 1
    assert denied[0]["outcome"] == "failure"

    totp, recovery_codes = _enable_mfa(client)
    fresh = _fresh_code(totp)
    wrong_password = _export(
        client, evidence["id"], password="Wrong-Password-99!", code=fresh
    )
    assert wrong_password.status_code == 403
    assert wrong_password.json()["error"]["code"] == "auth.reauth_failed"
    wrong_code = _export(client, evidence["id"], code="000000")
    assert wrong_code.status_code == 403
    assert wrong_code.json()["error"]["code"] == "auth.reauth_failed"
    assert PASSWORD not in wrong_password.text
    assert fresh not in wrong_password.text

    # A valid code that was already used for export cannot be replayed.
    accepted_code = _fresh_code(totp)
    accepted = _export(client, evidence["id"], code=accepted_code)
    assert accepted.status_code == 200, accepted.text
    replay = _export(client, evidence["id"], code=accepted_code)
    assert replay.status_code == 403
    assert replay.json()["error"]["code"] == "auth.reauth_failed"

    recovery_export = _export(client, evidence["id"], code=recovery_codes[0])
    assert recovery_export.status_code == 200, recovery_export.text
    reused_recovery = _export(client, evidence["id"], code=recovery_codes[0])
    assert reused_recovery.status_code == 403

    denied = client.get(
        "/api/v1/audit-events", params={"action": "evidence.export_denied"}
    ).json()["items"]
    assert len(denied) == 5
    assert all(item["outcome"] == "failure" for item in denied)
    assert all("password" not in item["details"] for item in denied)


def test_export_permissions_and_tenant_isolation(app):
    with TestClient(app) as owner:
        assert register_org(owner).status_code == 201
        evidence = _upload(owner)
        invite_and_accept(app, owner, email="analyst@example.org", role="analyst")
        invite_and_accept(app, owner, email="reviewer@example.org", role="reviewer")
        invite_and_accept(app, owner, email="auditor@example.org", role="auditor")
        _, recovery_codes = _enable_mfa(owner)
        first = _export(owner, evidence["id"], code=recovery_codes[0])
        assert first.status_code == 200, first.text

        with TestClient(app) as analyst:
            _login(analyst, "alpha-workspace", "analyst@example.org")
            denied = _export(analyst, evidence["id"], code="123456")
            assert denied.status_code == 403
            assert denied.json()["error"]["code"] == "authz.denied"

        with TestClient(app) as reviewer:
            _login(reviewer, "alpha-workspace", "reviewer@example.org")
            denied = _export(reviewer, evidence["id"], code="123456")
            assert denied.status_code == 403
            assert denied.json()["error"]["code"] == "authz.denied"

        with TestClient(app) as auditor:
            _login(auditor, "alpha-workspace", "auditor@example.org")
            _, auditor_recovery = _enable_mfa(auditor)
            allowed = _export(auditor, evidence["id"], code=auditor_recovery[0])
            assert allowed.status_code == 200, allowed.text

    with TestClient(app) as beta:
        assert register_org(beta, slug="beta-ws", email="beta@example.org").status_code == 201
        _enable_mfa(beta)
        missing = _export(beta, evidence["id"], code="123456")
        assert missing.status_code == 404
        assert missing.json()["error"]["code"] == "evidence.not_found"


def test_export_refuses_missing_original(client):
    assert register_org(client).status_code == 201
    evidence = _upload(client, b"missing original export evidence")
    _, recovery_codes = _enable_mfa(client)
    store_path = next(
        path
        for path in Path(client.app.state.settings.evidence_storage_root).rglob("*.bin")
    )
    store_path.unlink()
    response = _export(client, evidence["id"], code=recovery_codes[0])
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "evidence.object_missing"
