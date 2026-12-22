from __future__ import annotations

from conftest import PASSWORD, bearer, csrf_headers, invite_and_accept, register_org
from fastapi.testclient import TestClient


def test_tenants_cannot_read_or_change_each_other(app):
    with TestClient(app) as alpha:
        alpha_reg = register_org(alpha, slug="alpha-workspace", email="asha.rao@example.org")
        assert alpha_reg.status_code == 201
        alpha_user_id = alpha_reg.json()["user"]["id"]
        alpha_access = alpha_reg.json()["access_token"]

    with TestClient(app) as beta:
        beta_reg = register_org(
            beta,
            slug="beta-workspace",
            email="vikram.sen@example.org",
            owner_name="Vikram Sen",
            org_name="Beta Intelligence",
        )
        assert beta_reg.status_code == 201
        beta_user_id = beta_reg.json()["user"]["id"]
        beta_access = beta_reg.json()["access_token"]

    alpha_members = alpha.get("/api/v1/members").json()
    beta_members = beta.get("/api/v1/members").json()
    assert [member["user_id"] for member in alpha_members] == [alpha_user_id]
    assert [member["user_id"] for member in beta_members] == [beta_user_id]

    cross_patch = alpha.patch(
        f"/api/v1/members/{beta_user_id}",
        json={"status": "suspended"},
        headers=csrf_headers(alpha),
    )
    assert cross_patch.status_code == 404

    alpha_audit = alpha.get("/api/v1/audit-events").json()["items"]
    beta_audit = beta.get("/api/v1/audit-events").json()["items"]
    assert [event["sequence"] for event in alpha_audit] == [2, 1]
    assert [event["sequence"] for event in beta_audit] == [2, 1]
    alpha_provisioned = next(e for e in alpha_audit if e["action"] == "tenant.provisioned")
    beta_provisioned = next(e for e in beta_audit if e["action"] == "tenant.provisioned")
    assert alpha_provisioned["details"]["slug"] == "alpha-workspace"
    assert beta_provisioned["details"]["slug"] == "beta-workspace"
    assert all(event["actor_user_id"] == alpha_user_id for event in alpha_audit)
    assert all(event["actor_user_id"] == beta_user_id for event in beta_audit)

    # A token minted for Beta only ever resolves Beta, even when sent by the Alpha client.
    beta_me = alpha.get("/api/v1/auth/me", headers=bearer(beta_access))
    assert beta_me.status_code == 200
    assert beta_me.json()["tenant"]["slug"] == "beta-workspace"

    # The Alpha owner cannot borrow Beta's audit chain.
    beta_audit_with_alpha_cookie = alpha.get(
        "/api/v1/audit-events", headers=bearer(alpha_access)
    )
    assert beta_audit_with_alpha_cookie.status_code == 200
    alpha_events = beta_audit_with_alpha_cookie.json()["items"]
    assert len(alpha_events) == 2
    alpha_event = next(e for e in alpha_events if e["action"] == "tenant.provisioned")
    assert alpha_event["details"]["slug"] == "alpha-workspace"

    beta_verify = beta.get("/api/v1/audit-events/verify")
    assert beta_verify.status_code == 200
    assert beta_verify.json()["valid"] is True


def test_analyst_is_denied_audit_and_administration(app, client):
    assert register_org(client).status_code == 201
    invite_and_accept(app, client, email="neha.iyer@example.org", role="analyst", full_name="Neha Iyer")

    with TestClient(app) as analyst:
        login = analyst.post(
            "/api/v1/auth/login",
            json={"tenant_slug": "alpha-workspace", "email": "neha.iyer@example.org", "password": PASSWORD},
        )
        assert login.status_code == 200
        assert login.json()["role"] == "analyst"

        assert analyst.get("/api/v1/members").status_code == 200
        denied_audit = analyst.get("/api/v1/audit-events")
        assert denied_audit.status_code == 403
        assert denied_audit.json()["error"]["code"] == "authz.denied"

        denied_invite = analyst.post(
            "/api/v1/members/invitations",
            json={"email": "someone@example.org", "role": "auditor"},
            headers=csrf_headers(analyst),
        )
        assert denied_invite.status_code == 403

        denied_rotate = analyst.post("/api/v1/tenants/current/keys/rotate", headers=csrf_headers(analyst))
        assert denied_rotate.status_code == 403

    events = client.get("/api/v1/audit-events").json()["items"]
    denied_events = [event for event in events if event["action"] == "authz.denied"]
    assert len(denied_events) >= 3
    assert denied_events[0]["outcome"] == "denied"
    assert denied_events[0]["actor_user_id"] is not None


def test_admin_boundaries_and_access_revocation(app, client):
    assert register_org(client).status_code == 201
    owner_user_id = client.get("/api/v1/auth/me").json()["user"]["id"]
    admin_id = invite_and_accept(
        app, client, email="ravi.menon@example.org", role="admin", full_name="Ravi Menon"
    )

    with TestClient(app) as admin:
        login = admin.post(
            "/api/v1/auth/login",
            json={"tenant_slug": "alpha-workspace", "email": "ravi.menon@example.org", "password": PASSWORD},
        )
        assert login.status_code == 200
        admin_access = login.json()["access_token"]

        assert admin.get("/api/v1/audit-events").status_code == 200
        assert admin.post("/api/v1/audit-events/verify", headers=csrf_headers(admin)).status_code == 405
        verify = admin.get("/api/v1/audit-events/verify")
        assert verify.status_code == 200
        assert verify.json()["valid"] is True

        cannot_invite_owner = admin.post(
            "/api/v1/members/invitations",
            json={"email": "new.owner@example.org", "role": "owner"},
            headers=csrf_headers(admin),
        )
        assert cannot_invite_owner.status_code == 422

        cannot_touch_owner = admin.patch(
            f"/api/v1/members/{owner_user_id}",
            json={"role": "analyst"},
            headers=csrf_headers(admin),
        )
        assert cannot_touch_owner.status_code == 409
        assert cannot_touch_owner.json()["error"]["code"] == "member.owner_locked"

        cannot_rotate = admin.post("/api/v1/tenants/current/keys/rotate", headers=csrf_headers(admin))
        assert cannot_rotate.status_code == 403

        self_change = admin.patch(
            f"/api/v1/members/{admin_id}",
            json={"role": "analyst"},
            headers=csrf_headers(admin),
        )
        assert self_change.status_code == 409
        assert self_change.json()["error"]["code"] == "member.self_change"

        suspended = client.patch(
            f"/api/v1/members/{admin_id}",
            json={"status": "suspended"},
            headers=csrf_headers(client),
        )
        assert suspended.status_code == 200
        assert suspended.json()["status"] == "suspended"

        assert admin.get("/api/v1/auth/me").status_code == 401
        assert admin.get("/api/v1/auth/me", headers=bearer(admin_access)).status_code == 401

    overview = client.get("/api/v1/tenants/current/overview").json()
    assert overview["member_counts"]["active"] == 1
    assert overview["member_counts"]["suspended"] == 1
    assert overview["platform_phase"].startswith("Phase 1")


def test_invitation_acceptance_lifecycle_and_existing_accounts(app, client):
    assert register_org(client).status_code == 201

    invitation = client.post(
        "/api/v1/members/invitations",
        json={"email": "meera.nair@example.org", "role": "auditor"},
        headers=csrf_headers(client),
    )
    assert invitation.status_code == 201, invitation.text
    invite_body = invitation.json()
    token = invite_body["invite_token"]
    assert invite_body["email"] == "meera.nair@example.org"
    assert "token_hash" not in invite_body

    duplicate_invite = client.post(
        "/api/v1/members/invitations",
        json={"email": "meera.nair@example.org", "role": "auditor"},
        headers=csrf_headers(client),
    )
    assert duplicate_invite.status_code == 409

    with TestClient(app) as invitee:
        accepted = invitee.post(
            "/api/v1/auth/accept-invitation",
            json={"token": token, "full_name": "Meera Nair", "password": PASSWORD},
        )
        assert accepted.status_code == 200
        assert accepted.json() == {
            "accepted": True,
            "tenant_slug": "alpha-workspace",
            "requires_login": True,
        }

        reused = invitee.post(
            "/api/v1/auth/accept-invitation",
            json={"token": token, "full_name": "Meera Nair", "password": PASSWORD},
        )
        assert reused.status_code == 400

        login = invitee.post(
            "/api/v1/auth/login",
            json={"tenant_slug": "alpha-workspace", "email": "meera.nair@example.org", "password": PASSWORD},
        )
        assert login.status_code == 200
        assert login.json()["role"] == "auditor"
        assert invitee.get("/api/v1/audit-events").status_code == 200
        assert invitee.post(
            "/api/v1/members/invitations",
            json={"email": "blocked@example.org", "role": "analyst"},
            headers=csrf_headers(invitee),
        ).status_code == 403

    # An existing account can join another tenant only by proving its password.
    with TestClient(app) as beta:
        beta_reg = register_org(
            beta,
            slug="beta-workspace",
            email="vikram.sen@example.org",
            owner_name="Vikram Sen",
            org_name="Beta Intelligence",
        )
        assert beta_reg.status_code == 201
        beta_access = beta_reg.json()["access_token"]

    cross_invite = client.post(
        "/api/v1/members/invitations",
        json={"email": "vikram.sen@example.org", "role": "reviewer"},
        headers=csrf_headers(client),
    )
    assert cross_invite.status_code == 201
    cross_token = cross_invite.json()["invite_token"]

    with TestClient(app) as joiner:
        wrong_password = joiner.post(
            "/api/v1/auth/accept-invitation",
            json={"token": cross_token, "password": "Wrong-Password-999"},
        )
        assert wrong_password.status_code == 400
        accepted = joiner.post(
            "/api/v1/auth/accept-invitation",
            json={"token": cross_token, "password": PASSWORD},
        )
        assert accepted.status_code == 200
        cross_login = joiner.post(
            "/api/v1/auth/login",
            json={"tenant_slug": "alpha-workspace", "email": "vikram.sen@example.org", "password": PASSWORD},
        )
        assert cross_login.status_code == 200
        assert cross_login.json()["role"] == "reviewer"
        assert cross_login.json()["tenant"]["slug"] == "alpha-workspace"

    beta_me = beta.get("/api/v1/auth/me", headers=bearer(beta_access))
    assert beta_me.status_code == 200
    assert beta_me.json()["tenant"]["slug"] == "beta-workspace"
    assert beta_me.json()["role"] == "owner"
