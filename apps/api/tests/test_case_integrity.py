from __future__ import annotations

import hashlib
import json
import uuid

from conftest import PASSWORD, csrf_headers, invite_and_accept, register_org
from fastapi.testclient import TestClient
from sqlalchemy import select

from dharma_trace.models import EvidenceCustodyEvent


def _login(client: TestClient, slug: str, email: str) -> None:
    response = client.post(
        "/api/v1/auth/login",
        json={"tenant_slug": slug, "email": email, "password": PASSWORD},
    )
    assert response.status_code == 200, response.text


def _setup_case(client: TestClient, *, case_number: str = "CASE-2026-101") -> tuple[dict, str]:
    response = register_org(client)
    assert response.status_code == 201, response.text
    created = client.post(
        "/api/v1/cases",
        json={"case_number": case_number, "title": "Synthetic integrity case"},
        headers=csrf_headers(client),
    )
    assert created.status_code == 201, created.text
    return created.json(), client.get("/api/v1/auth/me").json()["tenant"]["id"]


def _upload(client: TestClient, data: bytes, title: str = "Synthetic evidence") -> dict:
    response = client.post(
        "/api/v1/evidence",
        data={"title": title, "content_type": "application/octet-stream"},
        files={"file": ("evidence.bin", data, "application/octet-stream")},
        headers=csrf_headers(client),
    )
    assert response.status_code == 201, response.text
    return response.json()["evidence"]


def _link(client: TestClient, case_id: str, evidence_id: str) -> None:
    response = client.post(
        f"/api/v1/cases/{case_id}/evidence",
        json={"evidence_id": evidence_id},
        headers=csrf_headers(client),
    )
    assert response.status_code == 201, response.text


def _check(client: TestClient, case_id: str):
    return client.post(
        f"/api/v1/cases/{case_id}/integrity-check", headers=csrf_headers(client)
    )


def _canonical_hash(report: dict) -> str:
    payload = {key: value for key, value in report.items() if key != "report_hash"}
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def test_case_integrity_check_returns_dated_hashed_report(client, db_session):
    case, _tenant_id = _setup_case(client)
    first_data = b"case integrity original one"
    second_data = b"case integrity original two"
    first = _upload(client, first_data, "First original")
    second = _upload(client, second_data, "Second original")
    _link(client, case["id"], first["id"])
    _link(client, case["id"], second["id"])

    response = _check(client, case["id"])
    assert response.status_code == 200, response.text
    report = response.json()
    assert report["report_version"] == 1
    assert report["case_id"] == case["id"]
    assert report["case_number"] == "CASE-2026-101"
    assert report["case_title"] == "Synthetic integrity case"
    assert report["case_status"] == "open"
    assert report["valid"] is True
    assert report["evidence_count"] == 2
    assert report["verified_count"] == 2
    assert report["failed_count"] == 0
    assert report["generated_at"]
    assert report["generated_by_user_id"]
    assert len(report["report_hash"]) == 64
    assert first_data.decode() not in response.text
    assert second_data.decode() not in response.text

    evidence_by_id = {item["evidence_id"]: item for item in report["evidence"]}
    assert set(evidence_by_id) == {first["id"], second["id"]}
    for evidence_id, data in ((first["id"], first_data), (second["id"], second_data)):
        item = evidence_by_id[evidence_id]
        assert item["digest_matches"] is True
        assert item["computed_digest"] == hashlib.sha256(data).hexdigest()
        assert item["failure_reason"] is None
        assert item["original_preserved"] is True
        assert item["custody_valid"] is True
        assert item["custody_checked_events"] == 2
        assert item["custody_head_sequence"] == 2
        assert len(item["custody_head_hash"]) == 64
        assert item["custody_first_invalid_sequence"] is None
        assert item["custody_event_id"]

    # The report hash covers the canonical JSON body without report_hash.
    assert _canonical_hash(report) == report["report_hash"]

    # Each check records a verified custody event and an audit event.
    for evidence_id in (first["id"], second["id"]):
        events = client.get(f"/api/v1/evidence/{evidence_id}/custody").json()["items"]
        assert [event["event_type"] for event in events] == ["ingested", "verified"]
    audit = client.get("/api/v1/audit-events").json()["items"]
    checked_audit = next(
        item for item in audit if item["action"] == "case.integrity_checked"
    )
    assert checked_audit["outcome"] == "success"
    assert checked_audit["resource_id"] == case["id"]
    assert checked_audit["details"]["report_hash"] == report["report_hash"]
    assert checked_audit["details"]["verified_count"] == 2
    assert checked_audit["details"]["failed_count"] == 0

    second_response = _check(client, case["id"])
    assert second_response.status_code == 200, second_response.text
    second_report = second_response.json()
    assert second_report["valid"] is True
    assert all(item["custody_head_sequence"] == 3 for item in second_report["evidence"])
    assert _canonical_hash(second_report) == second_report["report_hash"]
    assert second_report["report_hash"] != report["report_hash"]

    custody_events = list(
        db_session.scalars(
            select(EvidenceCustodyEvent).where(
                EvidenceCustodyEvent.evidence_id == uuid.UUID(first["id"])
            )
        )
    )
    assert len(custody_events) == 3


def test_case_integrity_check_detects_tampered_evidence(client, app):
    case, tenant_id = _setup_case(client)
    first = _upload(client, b"intact original")
    second = _upload(client, b"tampered original")
    _link(client, case["id"], first["id"])
    _link(client, case["id"], second["id"])
    store = app.state.evidence_store
    second_path = store._root / str(tenant_id) / f"{second['id']}.bin"
    original_bytes = second_path.read_bytes()
    second_path.write_bytes(b"tampered bytes that break the manifest")

    response = _check(client, case["id"])
    assert response.status_code == 200, response.text
    report = response.json()
    assert report["valid"] is False
    assert report["evidence_count"] == 2
    assert report["verified_count"] == 1
    assert report["failed_count"] == 1
    assert _canonical_hash(report) == report["report_hash"]
    items = {item["evidence_id"]: item for item in report["evidence"]}
    assert items[first["id"]]["digest_matches"] is True
    assert items[second["id"]]["digest_matches"] is False
    assert items[second["id"]]["failure_reason"] == "object_tampered"
    assert items[second["id"]]["custody_valid"] is True
    assert items[second["id"]]["custody_head_sequence"] == 2
    assert second_path.read_bytes() != original_bytes

    audit = client.get(
        "/api/v1/audit-events", params={"action": "case.integrity_checked"}
    ).json()["items"]
    assert audit[0]["outcome"] == "failure"
    assert audit[0]["details"]["failed_evidence_ids"] == [second["id"]]
    assert audit[0]["details"]["report_hash"] == report["report_hash"]


def test_case_integrity_check_detects_broken_custody_chain(client, db_session):
    case, _tenant_id = _setup_case(client)
    evidence = _upload(client, b"custody chain check original")
    _link(client, case["id"], evidence["id"])
    event = db_session.scalar(
        select(EvidenceCustodyEvent).where(
            EvidenceCustodyEvent.evidence_id == uuid.UUID(evidence["id"]),
            EvidenceCustodyEvent.sequence == 1,
        )
    )
    assert event is not None
    event.details = {"rewritten": True}
    db_session.commit()

    response = _check(client, case["id"])
    assert response.status_code == 200, response.text
    report = response.json()
    assert report["valid"] is False
    assert report["failed_count"] == 1
    item = report["evidence"][0]
    assert item["digest_matches"] is True
    assert item["custody_valid"] is False
    assert item["custody_first_invalid_sequence"] == 1
    assert _canonical_hash(report) == report["report_hash"]


def test_case_integrity_check_empty_case_and_tenant_isolation(app):
    with TestClient(app) as alpha:
        case, _tenant_id = _setup_case(alpha)
        response = _check(alpha, case["id"])
        assert response.status_code == 200, response.text
        report = response.json()
        assert report["valid"] is True
        assert report["evidence_count"] == 0
        assert report["verified_count"] == 0
        assert report["failed_count"] == 0
        assert report["evidence"] == []
        assert _canonical_hash(report) == report["report_hash"]

    with TestClient(app) as beta:
        assert (
            register_org(beta, slug="beta-ws", email="beta@example.org").status_code
            == 201
        )
        cross = _check(beta, case["id"])
        assert cross.status_code == 404
        assert cross.json()["error"]["code"] == "case.not_found"


def test_case_integrity_check_permissions(app):
    with TestClient(app) as owner:
        case, _tenant_id = _setup_case(owner)
        evidence = _upload(owner, b"permission check evidence")
        _link(owner, case["id"], evidence["id"])
        invite_and_accept(app, owner, email="analyst@example.org", role="analyst")
        invite_and_accept(app, owner, email="reviewer@example.org", role="reviewer")
        invite_and_accept(app, owner, email="auditor@example.org", role="auditor")
        invite_and_accept(app, owner, email="admin@example.org", role="admin")

        with TestClient(app) as analyst:
            _login(analyst, "alpha-workspace", "analyst@example.org")
            denied = _check(analyst, case["id"])
            assert denied.status_code == 403
            assert denied.json()["error"]["code"] == "authz.denied"

        for email in ("reviewer@example.org", "auditor@example.org", "admin@example.org"):
            with TestClient(app) as member:
                _login(member, "alpha-workspace", email)
                allowed = _check(member, case["id"])
                assert allowed.status_code == 200, allowed.text
                assert allowed.json()["valid"] is True
