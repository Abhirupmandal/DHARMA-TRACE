# DHARMA TRACE — Security

Status: Phase 1 (0.1.x). This document states what is implemented, what is not, and how to deploy the reference build without weakening it. It is not a certification or an audit report.

## Reporting a vulnerability

Do not open a public issue for a vulnerability. Report it privately to the repository maintainers through the GitLab confidential security advisory feature once the canonical GitLab project is configured. Until that remote exists, contact the maintainer who provided your repository access through a private channel. Include a description, reproduction steps, affected version and impact. Do not include real case data, real personal data or live credentials.

## Security objectives

1. A member of workspace A cannot read or change workspace B data through the API, tokens, invitations, audit views or keys.
2. A member can perform only the actions allowed by their current role and membership status.
3. Evidence and intelligence produced by later phases must remain attributable to their source and handling rules.
4. Compromise of one session must be revocable without affecting other sessions or tenants.
5. The audit trail must make silent modification detectable and must record denied actions as well as successful ones.

## Implemented controls (Phase 1)

### Identity and sessions

- **Passwords**: Argon2id (`time_cost=3`, `memory_cost=65536`, `parallelism=2`, 32-byte hash), minimum 12 characters and a small starter blocklist. Name/email fragments are rejected. Sign-in rehashes when parameters change.
- **Enumeration resistance**: unknown accounts, inactive memberships and wrong passwords return the same `auth.invalid_credentials` error. A dummy Argon2 verification spends comparable time.
- **Lockout**: five consecutive password or MFA failures lock the account for 15 minutes (configurable).
- **Access tokens**: JWT HS256, issuer/audience checked, strict algorithm allowlist, 15-minute default lifetime. Claims include user, tenant, session, role and AMR. Authorization uses the current membership role, not the token role.
- **Session checks**: every authenticated request loads the session and rejects revoked or expired sessions, inactive users, suspended tenants and suspended memberships. Logout, suspension and disabling MFA revoke sessions immediately.
- **Refresh tokens**: 48 random bytes with a non-secret tenant prefix; only SHA-256 hashes are stored. Every refresh rotates the token. Reuse of an already-used token revokes the whole session and writes a failure audit event.
- **Session lifetime**: fixed absolute session expiry (30 days default); refresh tokens expire after 7 days by default.
- **Cookies**: access, refresh and CSRF cookies are `HttpOnly` where appropriate, `SameSite=Lax`, and `Secure` in production (settings validation enforces this). Refresh cookie is restricted to `/api/v1/auth`. CSRF cookie is readable by the SPA for double-submit.
- **CSRF and Origin**: cookie-authenticated unsafe requests must send `X-CSRF-Token` equal to the `dharma_csrf` cookie. A request with a disallowed `Origin` is rejected. Bearer-token clients are not vulnerable to ambient cookie CSRF and are not required to send the header.
- **MFA**: TOTP (RFC 6238) with a ±1-step window and per-user last-used step tracking to block code replay. Ten single-use recovery codes are shown once at activation. Disabling MFA requires the password and a valid TOTP/recovery code.
- **Invitations**: 48 random bytes plus tenant prefix, stored as SHA-256, single use, 72-hour default expiry. An existing account must confirm its password. Accepting an invitation does not auto-sign-in, so a user with MFA still goes through the MFA step.

### Authorization and tenant isolation

- **Server-side RBAC**: permission checks run in FastAPI dependencies. Frontend navigation hides unavailable pages for usability only; direct API calls are still denied and audited.
- **Ownership protections**: owner membership cannot be changed in Phase 1; invitation/update schemas reject owner assignment; actors cannot change their own role or status; admins cannot modify owners.
- **Scoped queries**: every tenant-owned query includes `tenant_id` from the authenticated principal. Cross-tenant identifiers return 404 or are absent.
- **Transaction-local tenant context**: the API sets PostgreSQL `app.tenant_id` with `set_config(..., true)` before touching RLS-protected rows. Opaque tokens carry a non-secret tenant prefix so refresh and invitation lookups can bind the transaction before reading the token row.
- **PostgreSQL RLS**: the migration enables and forces RLS on tenant_keys, memberships, invitations, auth_sessions, refresh_tokens, audit_heads and audit_events. The runtime role must not be a superuser, must not have `BYPASSRLS`, and ideally must not own the tables. See the caveat below.
- **Financial separation**: no financial data exists in Phase 1. The `financial_restricted` handling class, separate audit records and restricted-environment requirements are specified for Phase 4 in the threat model and data-governance documents.

### Cryptography and key handling

- Each workspace gets an independent random 256-bit DEK. The DEK is wrapped with AES-256-GCM under the environment master key; associated data binds `tenant_id` and key version. A ciphertext moved to another tenant fails to unwrap.
- MFA seeds are encrypted with AES-256-GCM under a separate key with user-bound associated data.
- Master and MFA keys must decode to exactly 32 bytes; settings validation fails closed on malformed or short values.
- Rotation retires the active version and creates a new wrapped DEK. Retired versions remain for decryption. Phase 1 has no evidence payloads, so no re-encryption job runs.
- Refresh tokens, invitation tokens, recovery codes and CSRF tokens are generated with `secrets`. Passwords and raw tokens are never written to audit details.

### Audit logging

- Each workspace has one monotonically increasing sequence and SHA-256 chain. The event hash covers tenant, sequence, timestamp, actor, action, resource, outcome, source metadata, details and previous hash. The audit head row is locked during append on PostgreSQL.
- Actions recorded include provisioning, login success/failure, MFA challenge/failure/enable/disable, refresh rotation and reuse, logout, session revocation, invitation creation/acceptance, member changes, key rotation, authorisation denials and MFA-disabled session revocations.
- Verification recomputes the full chain and compares the result with the stored head. The PostgreSQL migration adds triggers that reject UPDATE, DELETE and TRUNCATE on `audit_events`.
- **Residual risk**: a hash chain with the head in the same database detects local edits but not a database administrator who rewrites every hash and the head. External signed checkpoints or WORM storage are required for stronger guarantees and are scheduled for Phase 9 hardening. Until then, export and independently preserve verification results if the audit trail must support adversarial scrutiny.

### Input, transport and abuse controls

- Pydantic request models reject unknown fields and validate lengths, patterns and email syntax.
- Request body limit is 1 MiB for JSON endpoints.
- Rate limits apply to registration, login (IP and account), MFA verification, refresh, invitations, acceptance and audit verification. Redis-backed fixed windows are shared across replicas; Redis failure returns 503 (fail closed). Without Redis, the in-memory limiter is per process and is suitable only for local development.
- Security headers include `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Content-Security-Policy`, `Permissions-Policy`, `Cache-Control: no-store` and HSTS when secure cookies/production mode are enabled.
- Host allowlisting uses `TrustedHostMiddleware`. CORS uses an explicit origin list with credentials enabled; production validation rejects `*`.
- Error envelopes avoid stack traces and internal details. Unexpected errors are logged server-side with a request ID.
- Pydantic validation errors omit the rejected input value.

### Secrets and configuration

- No secret is committed. `.env` is git-ignored. `scripts/generate_dev_env.py` writes random development values and does not print them.
- Production settings fail closed unless `DHARMA_SECURE_COOKIES=true` and the database URL is PostgreSQL.
- Dependency audit jobs are defined in `.gitlab-ci.yml` (`pip-audit`, `npm audit --omit=dev --audit-level=high`). They were not executed in the build environment used for this branch.

## Authorisation matrix

See [ARCHITECTURE.md](ARCHITECTURE.md#authorization-matrix-phase-1). Key points: only owners rotate keys; owners and admins invite and update non-owner members; owners, admins and auditors read and verify audit; analysts and reviewers can read the directory but cannot administer or read audit.

## Known limitations and residual risks

| Area | Limitation | Planned treatment |
| --- | --- | --- |
| OIDC / enterprise SSO | Not implemented. Local email/password + TOTP only. | OIDC provider integration with JWKS validation, MFA claim policy and tenant mapping before pilot |
| KMS / HSM | Environment master key by default; KMS/HSM backend available behind `KeyCustodyProvider` (`DHARMA_KEY_CUSTODY_BACKEND=kms`). | KMS client implementation and KEK rotation ceremony |
| Data encryption at rest | PostgreSQL volume encryption is not configured by this repo. DEKs are provisioned but no evidence is encrypted yet. | Managed disk encryption in deployment; Phase 2 evidence envelope encryption with tenant DEKs |
| RLS enforcement | Local compose uses the PostgreSQL owner/superuser role, which bypasses RLS. Application scoping is still active. | Production runtime role without superuser/BYPASSRLS; separate migrator role; verify with RLS tests against PostgreSQL |
| Audit anchoring | Chain head is stored in the same database; no WORM export or external signed checkpoint. | Periodic signed checkpoints in independent storage; WORM/object lock |
| Rate limiting | In-memory fallback is per process; client IP uses direct peer address, so reverse proxy headers must be handled carefully. | Redis in all multi-process deployments; trusted proxy configuration / trusted header policy |
| Email delivery | Not connected. Invitation links are returned once to the inviter. | Transactional email provider with signed, expiring links and delivery audit |
| Password lifecycle | No self-service password change or reset flow in Phase 1. | Authenticated password change; reset via verified email or OIDC |
| Ownership transfer | Owner role cannot be transferred or co-owned in Phase 1. | Audited ownership-transfer workflow with dual confirmation and re-authentication |
| Account recovery | No administrator recovery path; lost MFA codes require disabling MFA with password + remaining code. | Documented recovery policy with out-of-band identity proofing |
| TLS | Local compose serves HTTP on localhost. | TLS at a reverse proxy/load balancer in production; HSTS and secure cookies |
| Logging / monitoring | Structured logs and OpenTelemetry/Prometheus/Grafana are not wired in Phase 1. | Instrument API, audit pipeline and auth anomalies; alert on reuse detection and failed-chain checks |
| Backup restore | Runbooks only; no tested restore drill. | Automated backups and scheduled restore tests |
| PostgreSQL validation | Opt-in integration tests run migrations, RLS tenant isolation and append-only audit triggers on PostgreSQL 16 with a temporary database and a non-superuser `NOBYPASSRLS` role. The CI job is defined but has not yet run on GitLab. Local Compose still uses the superuser for the API. | Run the CI job and validate staging with separate migrator and runtime roles before any pilot |
| Fraud / AI features | Not present. No claim of accuracy, calibration or fitness. | Phase 6 research with documented evaluation and human review |

## Secure deployment checklist (before any pilot)

- [ ] Use a dedicated non-superuser, non-owner, `NOBYPASSRLS` database role for the API; run migrations with a separate role.
- [ ] Replace the environment master key with KMS/HSM-backed wrapping and document key custody.
- [ ] Terminate TLS in front of the API and web app; set `DHARMA_SECURE_COOKIES=true`; restrict `DHARMA_ALLOWED_HOSTS` and `DHARMA_CORS_ORIGINS`.
- [ ] Run Redis for shared rate limiting; close direct access to PostgreSQL and Redis from untrusted networks.
- [ ] Use a secret manager; do not ship `.env` files to servers.
- [ ] Enable database encryption, point-in-time recovery and tested restores.
- [ ] Export audit checkpoints to independently controlled storage.
- [ ] Configure centralised logging, alerting and time synchronisation.
- [ ] Complete an independent penetration test and threat-model review (Phase 9).
- [ ] Put a lawful-basis and data-protection review in place before processing any real personal or financial data.

## Security testing performed

Automated tests cover password policy, registration validation, cookie flags, CSRF rejection, Origin rejection, lockout, refresh rotation and reuse detection, session revocation, MFA replay and recovery, RBAC denials, cross-tenant member/audit isolation, audit tamper detection, key wrapping and rotation, settings fail-closed validation, security headers, request limits through code paths, rate limiting and standards schema constraints. See [docs/TESTING.md](docs/TESTING.md).

PostgreSQL RLS tenant isolation and append-only audit triggers are covered by `tests/test_postgres_integration.py`, which passed against PostgreSQL 16. Not performed in this environment: Redis limiter execution, Docker build/run, TLS inspection, browser automation, penetration testing, load testing or dependency-audit runs.
