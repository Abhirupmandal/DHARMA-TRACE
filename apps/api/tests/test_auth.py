from __future__ import annotations

from conftest import PASSWORD, bearer, csrf_headers, register_org
from fastapi.testclient import TestClient


def test_register_creates_tenant_owner_key_and_audit(client):
    response = register_org(client)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["mfa_required"] is False
    assert body["role"] == "owner"
    assert body["tenant"]["slug"] == "alpha-workspace"
    assert body["tenant"]["jurisdiction"] == "IN"
    assert "tenant.key.rotate" in body["permissions"]
    assert "audit.verify" in body["permissions"]
    assert body["access_token"]
    assert body["csrf_token"]

    cookies = response.headers.get_list("set-cookie")
    access_cookie = next(c for c in cookies if c.startswith("dharma_access="))
    refresh_cookie = next(c for c in cookies if c.startswith("dharma_refresh="))
    csrf_cookie = next(c for c in cookies if c.startswith("dharma_csrf="))
    assert "HttpOnly" in access_cookie
    assert "Path=/;" in access_cookie or access_cookie.endswith("Path=/")
    assert "HttpOnly" in refresh_cookie
    assert "Path=/api/v1/auth" in refresh_cookie
    assert "HttpOnly" not in csrf_cookie

    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200
    me_body = me.json()
    assert me_body["role"] == "owner"
    assert me_body["session"]["current"] is True
    assert me_body["user"]["mfa_enabled"] is False

    with_bearer = client.get("/api/v1/auth/me", headers=bearer(body["access_token"]))
    assert with_bearer.status_code == 200

    keys = client.get("/api/v1/tenants/current/keys")
    assert keys.status_code == 200
    assert len(keys.json()) == 1
    assert keys.json()[0]["version"] == 1
    assert "wrapped_dek" not in keys.json()[0]


def test_register_rejects_weak_password_duplicate_slug_and_email(client):
    weak = register_org(client, password="short")
    assert weak.status_code == 422
    assert weak.json()["error"]["code"] == "password.weak"
    name_based = register_org(client, password="Asha-Rao-Intelligence-2026")
    assert name_based.status_code == 422
    assert name_based.json()["error"]["code"] == "password.weak"

    first = register_org(client)
    assert first.status_code == 201

    duplicate_slug = register_org(client, email="other@example.org")
    assert duplicate_slug.status_code == 409
    assert duplicate_slug.json()["error"]["code"] == "tenant.slug_taken"

    duplicate_email = register_org(client, slug="second-workspace", org_name="Second Intelligence")
    assert duplicate_email.status_code == 409
    assert duplicate_email.json()["error"]["code"] == "account.email_taken"


def test_cookie_mutations_require_csrf_and_logout_revokes_session(client):
    registration = register_org(client)
    assert registration.status_code == 201
    access_token = registration.json()["access_token"]

    missing = client.post("/api/v1/auth/logout")
    assert missing.status_code == 403
    assert missing.json()["error"]["code"] == "security.csrf_failed"

    wrong = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": "wrong-token"})
    assert wrong.status_code == 403

    bad_origin = client.post(
        "/api/v1/auth/login",
        headers={"Origin": "https://attacker.example"},
        json={"tenant_slug": "alpha-workspace", "email": "asha.rao@example.org", "password": PASSWORD},
    )
    assert bad_origin.status_code == 403
    assert bad_origin.json()["error"]["code"] == "security.origin_denied"

    logged_out = client.post("/api/v1/auth/logout", headers=csrf_headers(client))
    assert logged_out.status_code == 200
    assert "dharma_access" not in client.cookies
    assert "dharma_refresh" not in client.cookies

    revoked_access = client.get("/api/v1/auth/me", headers=bearer(access_token))
    assert revoked_access.status_code == 401
    assert revoked_access.json()["error"]["code"] == "auth.invalid_token"


def test_refresh_rotation_and_reuse_detection(app, client):
    registration = register_org(client)
    assert registration.status_code == 201

    no_csrf = client.post("/api/v1/auth/refresh")
    assert no_csrf.status_code == 403

    old_refresh = client.cookies.get("dharma_refresh")
    old_csrf = client.cookies.get("dharma_csrf")
    assert old_refresh and old_csrf

    rotated = client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": old_csrf})
    assert rotated.status_code == 200, rotated.text
    new_refresh = client.cookies.get("dharma_refresh")
    assert new_refresh and new_refresh != old_refresh
    latest_access = rotated.json()["access_token"]

    still_valid = client.get("/api/v1/auth/me", headers=bearer(latest_access))
    assert still_valid.status_code == 200

    with TestClient(app) as replay_client:
        replay = replay_client.post(
            "/api/v1/auth/refresh",
            headers={
                "Cookie": f"dharma_refresh={old_refresh}; dharma_csrf={old_csrf}",
                "X-CSRF-Token": old_csrf,
            },
        )
        assert replay.status_code == 401
        assert replay.json()["error"]["code"] == "auth.refresh_reuse"

    after_reuse = client.get("/api/v1/auth/me", headers=bearer(latest_access))
    assert after_reuse.status_code == 401
    new_refresh_attempt = client.post("/api/v1/auth/refresh", headers=csrf_headers(client))
    assert new_refresh_attempt.status_code == 401


def test_lockout_after_repeated_bad_passwords(app, client):
    assert register_org(client).status_code == 201
    assert client.post("/api/v1/auth/logout", headers=csrf_headers(client)).status_code == 200

    for _ in range(5):
        response = client.post(
            "/api/v1/auth/login",
            json={
                "tenant_slug": "alpha-workspace",
                "email": "asha.rao@example.org",
                "password": "Wrong-Password-123",
            },
        )
        assert response.status_code == 401
        assert response.json()["error"]["code"] == "auth.invalid_credentials"

    locked = client.post(
        "/api/v1/auth/login",
        json={"tenant_slug": "alpha-workspace", "email": "asha.rao@example.org", "password": PASSWORD},
    )
    assert locked.status_code == 401

    unknown_tenant = client.post(
        "/api/v1/auth/login",
        json={"tenant_slug": "missing-workspace", "email": "asha.rao@example.org", "password": PASSWORD},
    )
    assert unknown_tenant.status_code == 401
    assert unknown_tenant.json()["error"]["code"] == "auth.invalid_credentials"


def test_sessions_can_be_listed_and_revoked(client):
    assert register_org(client).status_code == 201
    first_access = client.get("/api/v1/auth/me").json()
    assert first_access["session"]["current"] is True

    with TestClient(client.app) as second:
        login = second.post(
            "/api/v1/auth/login",
            json={"tenant_slug": "alpha-workspace", "email": "asha.rao@example.org", "password": PASSWORD},
        )
        assert login.status_code == 200

        sessions = second.get("/api/v1/auth/sessions").json()
        assert len(sessions) == 2
        other = next(session for session in sessions if not session["current"])
        revoked = second.delete(f"/api/v1/auth/sessions/{other['id']}", headers=csrf_headers(second))
        assert revoked.status_code == 200

        assert second.post("/api/v1/auth/logout", headers=csrf_headers(second)).status_code == 200

    first_client_after_revoke = client.get("/api/v1/auth/me")
    assert first_client_after_revoke.status_code == 401
