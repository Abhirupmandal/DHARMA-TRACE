# ADR 0003: Local Auth, Cookies and CSRF

Status: Accepted (Phase 1).

## Context

Phase 1 needs working authentication without external identity providers. Enterprise SSO is a future requirement, but the local path must already be secure and must not block later OIDC integration.

## Decision

Use local email/password authentication with:

- Argon2id password hashing.
- Short-lived JWT access tokens.
- Rotating opaque refresh tokens with reuse detection.
- Optional TOTP MFA and single-use recovery codes.
- Cookie sessions for the browser, with `HttpOnly`, `SameSite=Lax`, `Secure` in production and a readable CSRF cookie.
- Double-submit CSRF checks plus an Origin allowlist for cookie-authenticated unsafe requests.
- Bearer token support for API clients without CSRF.

## Consequences

- No external identity provider is required for local development.
- Browser and API-client use follow one session model.
- OIDC federation still needs to be designed and implemented before pilot.
- Cookie security depends on correct production TLS and host settings.
- Invitation links are returned once for manual delivery because email is not implemented.
