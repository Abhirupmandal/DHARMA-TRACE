from __future__ import annotations

import time

import pyotp
from conftest import PASSWORD, csrf_headers, register_org
from fastapi.testclient import TestClient


def _login(client: TestClient, password: str = PASSWORD):
    return client.post(
        "/api/v1/auth/login",
        json={"tenant_slug": "alpha-workspace", "email": "asha.rao@example.org", "password": password},
    )


def test_mfa_enrollment_login_replay_recovery_and_disable(client):
    assert register_org(client).status_code == 201

    enroll = client.post("/api/v1/auth/mfa/enroll", headers=csrf_headers(client))
    assert enroll.status_code == 200
    secret = enroll.json()["secret"]
    assert enroll.json()["provisioning_uri"].startswith("otpauth://totp/")

    totp = pyotp.TOTP(secret)
    activation_step = int(time.time()) // 30
    activated = client.post(
        "/api/v1/auth/mfa/activate",
        json={"code": totp.at(activation_step * 30)},
        headers=csrf_headers(client),
    )
    assert activated.status_code == 200, activated.text
    recovery_codes = activated.json()["recovery_codes"]
    assert len(recovery_codes) == 10
    assert len(set(recovery_codes)) == 10

    already_active = client.post("/api/v1/auth/mfa/enroll", headers=csrf_headers(client))
    assert already_active.status_code == 409

    assert client.post("/api/v1/auth/logout", headers=csrf_headers(client)).status_code == 200

    challenge = _login(client)
    assert challenge.status_code == 200
    challenge_body = challenge.json()
    assert challenge_body["mfa_required"] is True
    assert "dharma_access" not in client.cookies

    # Use the next TOTP step so the activation step cannot be replayed.
    login_step = int(time.time()) // 30 + 1
    login_code = totp.at(login_step * 30)
    verified = client.post(
        "/api/v1/auth/mfa/verify",
        json={"challenge_token": challenge_body["challenge_token"], "code": login_code},
    )
    assert verified.status_code == 200, verified.text
    assert verified.json()["user"]["mfa_enabled"] is True
    assert "otp" in client.get("/api/v1/auth/me").json()["session"]["amr"]

    assert client.post("/api/v1/auth/logout", headers=csrf_headers(client)).status_code == 200

    challenge_again = _login(client).json()
    replay = client.post(
        "/api/v1/auth/mfa/verify",
        json={"challenge_token": challenge_again["challenge_token"], "code": login_code},
    )
    assert replay.status_code == 401
    assert replay.json()["error"]["code"] == "auth.mfa_invalid"

    recovery_login = client.post(
        "/api/v1/auth/mfa/verify",
        json={"challenge_token": challenge_again["challenge_token"], "code": recovery_codes[0]},
    )
    assert recovery_login.status_code == 200, recovery_login.text
    assert set(client.get("/api/v1/auth/me").json()["session"]["amr"]) == {"pwd", "recovery"}

    assert client.post("/api/v1/auth/logout", headers=csrf_headers(client)).status_code == 200

    challenge_third = _login(client).json()
    reused_recovery = client.post(
        "/api/v1/auth/mfa/verify",
        json={"challenge_token": challenge_third["challenge_token"], "code": recovery_codes[0]},
    )
    assert reused_recovery.status_code == 401

    second_recovery = client.post(
        "/api/v1/auth/mfa/verify",
        json={"challenge_token": challenge_third["challenge_token"], "code": recovery_codes[1]},
    )
    assert second_recovery.status_code == 200

    wrong_disable = client.post(
        "/api/v1/auth/mfa/disable",
        json={"password": "Wrong-Password-123", "code": recovery_codes[2]},
        headers=csrf_headers(client),
    )
    assert wrong_disable.status_code == 400

    disabled = client.post(
        "/api/v1/auth/mfa/disable",
        json={"password": PASSWORD, "code": recovery_codes[2]},
        headers=csrf_headers(client),
    )
    assert disabled.status_code == 200

    assert client.post("/api/v1/auth/logout", headers=csrf_headers(client)).status_code == 200
    plain_login = _login(client)
    assert plain_login.status_code == 200
    assert plain_login.json()["mfa_required"] is False
    assert plain_login.json()["user"]["mfa_enabled"] is False


def test_mfa_activation_rejects_bad_code(client):
    assert register_org(client).status_code == 201
    assert client.post("/api/v1/auth/mfa/enroll", headers=csrf_headers(client)).status_code == 200
    bad = client.post(
        "/api/v1/auth/mfa/activate",
        json={"code": "000000"},
        headers=csrf_headers(client),
    )
    assert bad.status_code == 422
    assert bad.json()["error"]["code"] == "auth.mfa_invalid_code"
