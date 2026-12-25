# DHARMA TRACE API — Phase 1 and Phase 2 Evidence Contract

Base URL (local): `http://localhost:8000`. Machine-readable OpenAPI: `GET /api/v1/openapi.json`; interactive docs: `GET /api/docs`.

Phase 1 identity, security and tenant-isolation endpoints are listed first. Phase 2 adds the evidence endpoints described in the Evidence section and the case management and timeline endpoints described in the Cases section. Intelligence, financial, campaign, AI and exchange endpoints do not exist yet.

## Conventions

- JSON request and response bodies (UTF-8). Unknown request fields are rejected with `422`.
- Identifiers are UUID strings. Timestamps are ISO 8601 UTC (`+00:00`) and stored as UTC.
- All API responses are `Cache-Control: no-store` and include `X-Request-ID` (echoed if the client supplies a safe 8–64 character ID).
- Errors use one envelope:

```json
{
  "error": {
    "code": "authz.denied",
    "message": "You do not have permission to perform this action",
    "details": null
  },
  "request_id": "8f2c1d0e9b7a4c3d8e1f0a2b3c4d5e6f"
}
```

- Common status codes: `200` OK, `201` created, `400` invalid business action, `401` authentication failed/required, `403` permission, CSRF, Origin or access denied, `404` not found or not in tenant scope, `405` method not allowed, `409` state conflict, `413` body too large, `422` validation or policy failure, `429` rate limited with `Retry-After`, `500` unexpected, `503` rate limiter unavailable.

## Authentication

The API supports two methods against the same sessions:

1. **Cookie session (browser)**
   - `dharma_access` — JWT access token, `HttpOnly`, `SameSite=Lax`, path `/`, 15-minute default lifetime, `Secure` in production.
   - `dharma_refresh` — opaque tenant-scoped refresh token, `HttpOnly`, `SameSite=Lax`, path `/api/v1/auth`, 7-day default lifetime, rotated on every refresh.
   - `dharma_csrf` — readable CSRF token, `SameSite=Lax`, path `/`, `Secure` in production.
   - Unsafe methods (`POST`, `PATCH`, `DELETE`) with cookie credentials must send `X-CSRF-Token` equal to the `dharma_csrf` cookie. Browser requests with an `Origin` header must match the configured CORS allowlist.
2. **Bearer token (API client)**
   - Send `Authorization: Bearer <access_token>` using the `access_token` returned by registration, login, MFA verification or refresh.
   - Bearer requests are not subject to the CSRF double-submit check. Do not store access tokens in browser local storage.

MFA flow: `/auth/login` returns `{mfa_required: true, challenge_token, expires_in}` without setting session cookies. Submit the challenge token and a 6-digit TOTP code or recovery code to `/auth/mfa/verify` to receive the session.

Rate limits use a fixed window keyed by client IP (and by tenant + email hash for login). Defaults: registration 5/hour; login 30/5 min per IP and 10/15 min per account; MFA verify 30/5 min; refresh 120/5 min; invitations 60/hour; invitation acceptance 20/hour; audit verify 30/5 min.

## Endpoint summary

`permission` applies to authenticated routes. Public routes still apply rate limits and validation.

| Method | Path | Access | Purpose |
| --- | --- | --- | --- |
| GET | `/health/live` | Public | Liveness, version |
| GET | `/health/ready` | Public | Database readiness; `503` when unavailable |
| POST | `/api/v1/auth/register-organization` | Public | Create workspace, wrapped DEK, owner and first session |
| POST | `/api/v1/auth/login` | Public | Password sign-in; returns tokens or MFA challenge |
| POST | `/api/v1/auth/mfa/verify` | Public | Complete MFA challenge with TOTP/recovery code |
| POST | `/api/v1/auth/refresh` | Refresh cookie + CSRF | Rotate refresh token; issue new access token |
| POST | `/api/v1/auth/accept-invitation` | Public | Accept an invitation; never auto-signs in |
| POST | `/api/v1/auth/logout` | Session + CSRF | Revoke current session, clear cookies |
| GET | `/api/v1/auth/me` | Session | Current user, tenant, role, permissions, session |
| GET | `/api/v1/auth/sessions` | Session | Caller's sessions in the current tenant |
| DELETE | `/api/v1/auth/sessions/{session_id}` | Session + CSRF | Revoke one of the caller's sessions |
| POST | `/api/v1/auth/mfa/enroll` | Session + CSRF | Generate and store pending MFA secret |
| POST | `/api/v1/auth/mfa/activate` | Session + CSRF | Verify first TOTP code; enable MFA; return recovery codes |
| POST | `/api/v1/auth/mfa/disable` | Session + CSRF | Disable MFA with password + code; revoke other sessions |
| GET | `/api/v1/tenants/current` | `tenant.read` | Current workspace profile |
| GET | `/api/v1/tenants/current/overview` | `tenant.read` | Counts, key metadata and Phase 1 posture |
| GET | `/api/v1/tenants/current/keys` | `tenant.read` | Key version metadata (never key material) |
| POST | `/api/v1/tenants/current/keys/rotate` | `tenant.key.rotate` | Retire active DEK version, create new active version |
| GET | `/api/v1/members` | `member.read` | Membership directory |
| POST | `/api/v1/members/invitations` | `member.invite` | Create single-use invitation; raw token returned once |
| PATCH | `/api/v1/members/{user_id}` | `member.update` | Change non-owner member role and/or status |
| GET | `/api/v1/audit-events` | `audit.read` | Page and filter the workspace audit chain |
| GET | `/api/v1/audit-events/verify` | `audit.verify` | Recompute the full workspace chain |
| POST | `/api/v1/checkpoints` | `audit.verify` | Write a signed checkpoint of audit and custody heads |
| GET | `/api/v1/checkpoints` | `audit.read` | List signed checkpoints for the workspace |
| GET | `/api/v1/checkpoints/verify` | `audit.verify` | Verify checkpoint signatures and compare the latest checkpoint with the database |
| GET | `/api/v1/integrity-alerts` | `integrity.alert.read` | List checkpoint verification alerts for owners and auditors |
| POST | `/api/v1/evidence` | `evidence.ingest` | Ingest one evidence file (multipart upload) |
| GET | `/api/v1/evidence` | `evidence.read` | List evidence metadata for the tenant |
| GET | `/api/v1/evidence/{evidence_id}` | `evidence.read` | Read one evidence metadata record |
| POST | `/api/v1/evidence/{evidence_id}/verify` | `evidence.verify` | Decrypt and re-check the stored SHA-256 digest |
| GET | `/api/v1/evidence/{evidence_id}/custody` | `evidence.read` | List the hash-chained custody events for one evidence record |
| GET | `/api/v1/evidence/{evidence_id}/custody/verify` | `evidence.verify` | Recompute and verify one evidence record's custody chain |
| POST | `/api/v1/evidence/{evidence_id}/export` | `evidence.export` | Export an evidence original as a verifiable package (password + MFA) |
| POST | `/api/v1/cases` | `case.manage` | Create a case in the tenant workspace |
| GET | `/api/v1/cases` | `case.read` | List cases with evidence counts |
| GET | `/api/v1/cases/{case_id}` | `case.read` | Read one case |
| PATCH | `/api/v1/cases/{case_id}` | `case.manage` | Update case fields or status |
| POST | `/api/v1/cases/{case_id}/evidence` | `case.manage` | Link an evidence record to a case |
| DELETE | `/api/v1/cases/{case_id}/evidence/{evidence_id}` | `case.manage` | Unlink an evidence record from a case |
| GET | `/api/v1/cases/{case_id}/evidence` | `case.read` | List linked evidence metadata |
| GET | `/api/v1/cases/{case_id}/timeline` | `case.read` | Reconstruct the case timeline from case and custody events |
| POST | `/api/v1/cases/{case_id}/integrity-check` | `evidence.verify` | Verify all linked evidence and custody chains; return a dated, hashed report |

## Selected request and response examples

### Register an institution workspace

`POST /api/v1/auth/register-organization` → `201 TokenResponse`

```json
{
  "organization_name": "Example Financial Intelligence Unit",
  "tenant_slug": "example-fiu",
  "jurisdiction": "IN",
  "full_name": "Asha Rao",
  "email": "asha.rao@example.org",
  "password": "Correct-Horse-Battery-9!"
}
```

The response includes `access_token`, `expires_in`, `csrf_token`, `user`, `tenant`, `role` (`owner`) and `permissions`, and sets the three cookies. `tenant_slug` must match `^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$`. `jurisdiction` is two uppercase letters. Passwords follow the policy in `SECURITY.md`.

### Sign in

`POST /api/v1/auth/login` → `200 TokenResponse | MfaRequiredResponse`

```json
{ "tenant_slug": "example-fiu", "email": "asha.rao@example.org", "password": "Correct-Horse-Battery-9!" }
```

Without MFA: `TokenResponse` with cookies. With MFA:

```json
{ "mfa_required": true, "challenge_token": "<short-lived JWT>", "expires_in": 300 }
```

`POST /api/v1/auth/mfa/verify` → `200 TokenResponse`

```json
{ "challenge_token": "<token>", "code": "123456" }
```

`code` accepts a 6-digit TOTP code or a recovery code in `XXXX-XXXX-XXXX` form. Reusing a TOTP step or recovery code fails.

### Refresh and logout

`POST /api/v1/auth/refresh` requires the refresh cookie and matching `X-CSRF-Token`. It returns a new `TokenResponse` and rotates both the refresh token and CSRF token. Reuse of an old refresh token revokes the session and returns `401 auth.refresh_reuse`. There is no request body.

`POST /api/v1/auth/logout` requires a session and CSRF header. It revokes the session and refresh tokens immediately and clears cookies.

### Invite and accept

`POST /api/v1/members/invitations` → `201 InvitationCreatedOut`

```json
{ "email": "meera.nair@example.org", "role": "auditor" }
```

`role` is one of `admin`, `analyst`, `reviewer`, `auditor`. `owner` is rejected. The response contains the invitation metadata plus `invite_token` exactly once. Email delivery is not implemented; deliver the token/link over a trusted channel.

`POST /api/v1/auth/accept-invitation` → `200 AcceptInvitationResponse`

```json
{
  "token": "<invite_token>",
  "full_name": "Meera Nair",
  "password": "Correct-Horse-Battery-9!"
}
```

`full_name` is required for a new account. For an existing account, the supplied password must match the existing account password and `full_name` is ignored. No session is created; the user signs in normally. Response: `{"accepted": true, "tenant_slug": "example-fiu", "requires_login": true}`.

### Update a member

`PATCH /api/v1/members/{user_id}` → `200 MemberOut`

```json
{ "role": "reviewer", "status": "active" }
```

At least one field is required. Owner membership, self-changes and admin changes to owners return `409`. Suspending revokes the target's sessions in the current tenant.

### Audit queries

`GET /api/v1/audit-events?limit=50&before_sequence=25&action=member.invited&outcome=success`

- `limit`: 1–200, default 50.
- `before_sequence`: return events with a lower sequence, newest first.
- `action`: exact action string, e.g. `auth.login_failed`.
- `outcome`: `success`, `failure` or `denied`.

Response: `{ "items": [AuditEventOut...], "has_more": true }`. Each event includes both `prev_hash` and `event_hash`, actor, source metadata, request ID and JSON `details`.

`GET /api/v1/audit-events/verify` → `200 AuditVerifyResponse`

```json
{
  "valid": true,
  "checked_events": 12,
  "first_invalid_sequence": null,
  "head_sequence": 12,
  "computed_last_hash": "…"
}
```

A read-only action; verification is a `GET` with a rate limit. There are no update or delete routes for audit events.

### Key rotation

`POST /api/v1/tenants/current/keys/rotate` → `201 TenantKeyOut` (owner only). The response has `version`, `algorithm`, `kek_id`, `status` and timestamps. Wrapped key material is never returned. Retired versions remain listed for decryption.

## Permission reference

| Permission | Owner | Admin | Analyst | Reviewer | Auditor |
| --- | --- | --- | --- | --- | --- |
| `tenant.read` | yes | yes | yes | yes | yes |
| `tenant.key.rotate` | yes | – | – | – | – |
| `member.read` | yes | yes | yes | yes | yes |
| `member.invite` | yes | yes | – | – | – |
| `member.update` | yes | yes | – | – | – |
| `audit.read` | yes | yes | – | – | yes |
| `audit.verify` | yes | yes | – | – | yes |
| `integrity.alert.read` | yes | – | – | – | yes |
| `evidence.read` | yes | yes | yes | yes | yes |
| `evidence.ingest` | yes | yes | yes | – | – |
| `evidence.verify` | yes | yes | – | yes | yes |
| `evidence.export` | yes | yes | – | – | yes |
| `case.read` | yes | yes | yes | yes | yes |
| `case.manage` | yes | yes | yes | – | – |

`tenant.update` is defined in code for future organisation settings but no endpoint exposes it in Phase 1.

## Audit action names (Phase 1)

`tenant.provisioned`, `tenant.key_rotated`, `auth.registration_completed`, `auth.login_succeeded`, `auth.login_failed`, `auth.mfa_challenge_issued`, `auth.mfa_failed`, `auth.mfa_enrollment_started`, `auth.mfa_enabled`, `auth.mfa_disabled`, `auth.refresh_reuse_detected`, `auth.refresh_failed`, `auth.token_refreshed`, `auth.logout`, `auth.session_revoked`, `authz.denied`, `member.invited`, `member.joined`, `member.updated`, `evidence.ingested`, `evidence.verified`, `evidence.analysis_copy_created`, `evidence.exported`, `evidence.export_denied`, `case.created`, `case.updated`, `case.status_changed`, `case.evidence_linked`, `case.evidence_unlinked`, `case.integrity_checked`, `integrity.checkpoint_created`, `integrity.alert_raised`, `integrity.alert_updated`, `integrity.alert_resolved`.

Audit `details` never include passwords, raw tokens, MFA secrets or recovery codes.

## Selected error codes

| HTTP | Code | Meaning |
| --- | --- | --- |
| 400 | `invitation.invalid` | Invitation token unknown, expired, revoked or used |
| 400 | `auth.mfa_disable_failed` | Wrong password or code when disabling MFA |
| 401 | `auth.invalid_credentials` | Generic sign-in failure (unknown account, wrong password, locked or inactive membership) |
| 401 | `auth.invalid_token` | Access token invalid, expired or session revoked |
| 401 | `auth.invalid_refresh` | Refresh cookie missing, expired or session inactive |
| 401 | `auth.refresh_reuse` | Previously used refresh token replayed; session revoked |
| 401 | `auth.mfa_invalid` | Expired MFA challenge or invalid/replayed code |
| 403 | `authz.denied` | Role lacks the required permission; denial is audited |
| 403 | `security.csrf_failed` | Cookie-authenticated unsafe request missing/mismatched CSRF header |
| 403 | `security.origin_denied` | `Origin` not in the allowlist |
| 409 | `member.owner_locked` | Owner membership cannot be changed in Phase 1 |
| 409 | `member.self_change` | Actor tried to change their own membership |
| 409 | `invitation.pending_exists` | An active invitation already exists for the email |
| 409 | `tenant.slug_taken`, `account.email_taken` | Registration uniqueness conflict |
| 422 | `password.weak` | Password policy rejection |
| 422 | `request.validation_failed` | Schema validation failure; details list field and reason without values |
| 429 | `rate_limit.exceeded` | Limit exceeded; see `Retry-After` |
| 503 | `rate_limiter.unavailable` | Redis unavailable; request rejected to fail closed |

## Evidence (Phase 2 / DT-031)

Evidence originals are uploaded as `multipart/form-data`. The server computes SHA-256 over the received bytes; a client-supplied digest is never accepted or trusted. The plaintext is encrypted with the tenant's active DEK and written to the tenant-isolated object store. Only metadata is stored in PostgreSQL; file bytes are never returned by ordinary metadata endpoints.

### Ingest evidence

`POST /api/v1/evidence` (cookie session + CSRF, or bearer) → `201 EvidenceIngestResponse`

Form fields:

- `file` (required): the evidence original.
- `title` (required, 1–200 chars).
- `content_type` (required, 1–120 chars): declared content type. It is stored as metadata and is not trusted for content decisions.
- `handling_classification` (optional, ≤64 chars).
- `case_reference` (optional, ≤120 chars): case identifier supplied by the caller.
- `metadata` (optional): JSON object encoded as a string.

Limits: file size is capped by `DHARMA_EVIDENCE_MAX_BYTES` (default 10 MiB). Empty files return `400 evidence.empty`; oversized files return `413 evidence.too_large`. Duplicate content (same SHA-256 digest) within one tenant returns `409 evidence.duplicate`. The response contains the evidence metadata and `custody_event_id`. The ingest writes an `INGESTED` custody event and an `evidence.ingested` audit event in the same transaction.

### List and read evidence metadata

`GET /api/v1/evidence?limit=50` → `200 { "items": [EvidenceRecordOut...], "has_more": false }`

`GET /api/v1/evidence/{evidence_id}` → `200 EvidenceRecordOut`

Both return metadata only: id, tenant id, title, content type, size, SHA-256 digest, opaque storage URI, key version, `original_preserved`, status, handling classification, case reference, metadata and timestamps. Responses never include file content or cancellable download links. Cross-tenant identifiers return `404 evidence.not_found`.

### Verify evidence

`POST /api/v1/evidence/{evidence_id}/verify` → `200 EvidenceVerifyResponse`

The API re-reads the stored encrypted object, decrypts it with the key version recorded at ingest, recomputes SHA-256 and compares it with the stored digest. Verification always records a `VERIFIED` custody event and an `evidence.verified` audit event (outcome `success` or `failure`). Failure reasons are coarse codes: `object_missing`, `object_tampered`, `decrypt_failed`, `digest_mismatch`, `original_not_preserved`; they never include file content. The storage layer also keeps a SHA-256 manifest for every stored object and rejects tampered or incomplete objects on read.

```json
{
  "evidence_id": "…",
  "digest_matches": true,
  "stored_digest": "…",
  "computed_digest": "…",
  "original_preserved": true,
  "failure_reason": null,
  "custody_event_id": "…",
  "verified_at": "2026-12-22T00:00:00+00:00"
}
```

### Original preservation

- Originals are written with exclusive create; an existing evidence object can never be overwritten through the store or the API.
- Analysis copies use a separate `tenant-analysis://` namespace and purpose (`evidence-analysis`) and never modify the original.
- A failed ingest deletes the stored ciphertext before returning the error, so no misleading evidence record or orphan object remains.
- Duplicate uploads respect the `(tenant_id, sha256_digest)` unique constraint.

### Chain of custody (DT-032)

`GET /api/v1/evidence/{evidence_id}/custody` → `200 { "items": [CustodyEventOut...] }`

Returns the custody events for one evidence record in ascending `sequence` order. Each event has `id`, `tenant_id`, `evidence_id`, `sequence`, `event_type`, `actor_user_id`, `occurred_at`, `details`, `prev_hash` and `event_hash`. Events never include file content. Sequence starts at 1 for each evidence record; `prev_hash` is `"0" * 64` for the first event and the previous `event_hash` after that.

The event hash is SHA-256 over `prev_hash + "\n" + canonical_json(payload)` where `payload` contains `tenant_id`, `evidence_id`, `sequence`, `occurred_at` (UTC ISO 8601), `event_type`, `actor_user_id`, `details` and `prev_hash`. Keys are sorted and JSON uses compact separators. The hash is unkeyed, like the audit chain.

`GET /api/v1/evidence/{evidence_id}/custody/verify` → `200 CustodyVerifyResponse`

```json
{
  "valid": true,
  "checked_events": 2,
  "first_invalid_sequence": null,
  "head_sequence": 2,
  "computed_last_hash": "…"
}
```

Verification recomputes every custody event hash and compares the result with the stored head for that evidence record. It detects edited events, broken links and a deleted trailing event or head mismatch. A read-only `GET` with a rate limit. There are no update or delete routes for custody events.

Every custody event is appended under a row lock on the evidence record and its custody head. In PostgreSQL, database triggers reject `UPDATE`, `DELETE` and `TRUNCATE` on `evidence_custody_events`. Verification is `GET`-only and has no side effects; it records no new custody event. Cross-tenant identifiers return `404 evidence.not_found`.

### Evidence permissions and error codes

| Permission | Owner | Admin | Analyst | Reviewer | Auditor |
| --- | --- | --- | --- | --- | --- |
| `evidence.read` | yes | yes | yes | yes | yes |
| `evidence.ingest` | yes | yes | yes | – | – |
| `evidence.verify` | yes | yes | – | yes | yes |
| `evidence.export` | yes | yes | – | – | yes |

`evidence.read` allows listing custody events. `evidence.verify` allows custody-chain verification in addition to file verification. `evidence.export` allows controlled export of an evidence original with password and MFA confirmation.

| HTTP | Code | Meaning |
| --- | --- | --- |
| 400 | `evidence.empty` | Uploaded file is empty |
| 400 | `evidence.invalid_metadata` | `metadata` form field is not a JSON object |
| 404 | `evidence.not_found` | Evidence record missing or outside tenant scope |
| 409 | `evidence.duplicate` | Same SHA-256 digest already exists for this tenant |
| 413 | `evidence.too_large` | File exceeds `DHARMA_EVIDENCE_MAX_BYTES` |
| 500 | `evidence.storage_failed` | Object store refused or failed the write |
| 500 | `evidence.integrity_check_failed` | Read-back verification after ingest failed; no record was kept |
| 500 | `tenant.key_unavailable` | The tenant DEK could not be unwrapped |

### Controlled export and offline verification

`POST /api/v1/evidence/{evidence_id}/export` → `200 application/zip`

Requires `evidence.export` (owner, admin, auditor) and is rate limited to 20 requests per 5 minutes per IP. The request body must confirm the action with two factors:

```json
{ "password": "Correct-Horse-Battery-9!", "mfa_code": "123456", "reason": "Court order 2026-14" }
```

- `password` (required): the caller's current account password.
- `mfa_code` (required): a 6-digit TOTP code or an unused recovery code. The account must have MFA enabled; TOTP steps and recovery codes are single use, like sign-in.
- `reason` (optional, ≤500 chars): a short note stored in the custody and audit events.

The API re-verifies the stored original, then creates a ZIP package and records an `EXPORTED` custody event and an `evidence.exported` audit event in the same transaction. The package contains two entries:

- `original.bin`: the evidence original bytes, unchanged.
- `manifest.json`: `version`, `package_id`, `exported_at`, `exported_by_user_id`, `tenant_id`, `reason`, `confirmation_method`, `signing_key_id`, evidence metadata, `original` (path, SHA-256, size), `custody_head`, the full `custody_events` chain (including the new `exported` event), `package_hash` and `signature`.

Rules:

- `package_hash` is SHA-256 over canonical JSON of the manifest without `package_hash` and `signature`.
- `signature` is HMAC-SHA256 over `b"dharma-trace:export-package:v1:" + package_hash`, keyed with `DHARMA_CHECKPOINT_KEY` (or the master-key-derived checkpoint key when unset). `signing_key_id` is `export-hmac-sha256-v1`.
- Custody events are serialized with UTC ISO 8601 timestamps and hashed with the same rule as `GET /evidence/{id}/custody/verify`.
- Response headers `X-Package-SHA256` and `X-Evidence-SHA256` carry the package hash and the original SHA-256. The file name is `dharma-export-{evidence_id}.zip`.
- A failed confirmation returns `403 auth.reauth_failed` with a generic message, increments the failed-attempt counter and records an `evidence.export_denied` audit event. An account without MFA returns `409 auth.mfa_required`, also audited as `evidence.export_denied`.
- Exporting a missing evidence record returns `404 evidence.not_found`. A missing or tampered original returns `404 evidence.object_missing` or `409 evidence.integrity_mismatch`.

The package is decrypted plaintext. Store and transfer it according to the evidence `handling_classification` and keep the custody record together with it.

#### Standalone offline verifier

`tools/verify_export.py` checks a package without the server. It uses only the Python standard library.

```bash
python tools/verify_export.py dharma-export-<evidence_id>.zip
python tools/verify_export.py package.zip --key "<base64 DHARMA_CHECKPOINT_KEY>"
python tools/verify_export.py package.zip --key-file checkpoint-key.txt --expect-sha256 <hex>
```

The tool prints a JSON report and exits `0` when the package is valid, `1` when a check fails and `2` for a usage or key error. It checks:

1. The ZIP has exactly `manifest.json` and `original.bin` and the manifest has the expected format.
2. `package_hash` matches the manifest.
3. The original size and SHA-256 match the manifest and the evidence metadata.
4. Every custody event hash, sequence and link recomputes from genesis, the custody head matches the last event, and the last event is the `exported` event for this package.
5. When `--key` or `--key-file` is supplied, `signature` matches the HMAC over `package_hash`. Without the key, `signature_verified` is `null` and the report proves internal consistency only: an attacker can rewrite the whole package and recompute unkeyed hashes.
6. When `--expect-sha256` is supplied, the original SHA-256 must match an independently obtained digest.

Issue codes: `package_unreadable`, `package_entries`, `manifest_valid`, `package_hash_matches`, `original_size_matches`, `original_hash_matches`, `custody_chain_invalid`, `custody_head_mismatch`, `export_event_mismatch`, `expected_sha256_matches`, `signature_valid`.

| HTTP | Code | Meaning |
| --- | --- | --- |
| 403 | `auth.reauth_failed` | Wrong password or invalid/replayed MFA code for export |
| 409 | `auth.mfa_required` | Account has no active MFA; export requires it |
| 404 | `evidence.object_missing` | Stored evidence original is missing |
| 409 | `evidence.integrity_mismatch` | Stored evidence original failed integrity verification |
| 409 | `evidence.original_not_preserved` | Evidence record is marked as not preserved |

## Cases and timeline reconstruction (Phase 2 / DT-033)

Cases group evidence records inside one tenant workspace. Cases never copy, change or decrypt evidence originals. `evidence_records.case_reference` remains free-text ingest metadata; the authoritative link is the tenant-scoped `case_evidence_links` row.

### Create, list and update cases

`POST /api/v1/cases` → `201 CaseOut`

```json
{
  "case_number": "CASE-2026-001",
  "title": "Synthetic phishing enquiry",
  "description": "Optional free-text summary",
  "classification": "confidential"
}
```

- `case_number` (required, 2–60 chars): pattern `^[A-Za-z0-9][A-Za-z0-9._-]{1,58}$`, unique per tenant. A duplicate returns `409 case.number_taken`.
- `title` (required, 1–200 chars), `description` (optional, ≤4000 chars), `classification` (optional, ≤64 chars).
- New cases start in status `open`.

`GET /api/v1/cases?limit=50&status=open` → `200 CaseListResponse`

Returns `{ "items": [CaseOut...], "has_more": false }`, newest first. `status` is optional and accepts `open`, `under_review` or `closed`. `CaseOut` includes `evidence_count`.

`GET /api/v1/cases/{case_id}` → `200 CaseOut`

`PATCH /api/v1/cases/{case_id}` → `200 CaseOut`

Accepts any of `title`, `description`, `classification` and `status` (`open`, `under_review`, `closed`). At least one field is required. Setting `description` or `classification` to `null` clears it. Closing a case sets `closed_at`; reopening clears it. Status changes append a `status_changed` timeline event and `case.status_changed` audit event. Changes to other fields append a `case_updated` timeline event and `case.updated` audit event. A status-only change emits no `case_updated` event.

### Link and list case evidence

`POST /api/v1/cases/{case_id}/evidence` → `201 CaseEvidenceLinkOut`

```json
{ "evidence_id": "…", "note": "Optional context, ≤500 chars" }
```

The evidence record must belong to the same tenant; otherwise the API returns `404 evidence.not_found`. Linking the same evidence twice returns `409 case.evidence_already_linked`. The response contains `id`, `case_id`, `evidence_id`, `linked_by_user_id`, `linked_at`, `note` and the evidence metadata (`EvidenceRecordOut`, no file bytes).

`DELETE /api/v1/cases/{case_id}/evidence/{evidence_id}` → `204`

Removes the link and appends an `evidence_unlinked` timeline event and `case.evidence_unlinked` audit event. The evidence record and its custody chain are unchanged. Unlinking an absent link returns `404 case.evidence_link_not_found`.

`GET /api/v1/cases/{case_id}/evidence` → `200 { "items": [CaseEvidenceLinkOut...] }`

Returns linked evidence metadata in link order. Cross-tenant case or evidence identifiers return `404`.

### Timeline reconstruction

`GET /api/v1/cases/{case_id}/timeline` → `200 CaseTimelineResponse`

```json
{
  "case_id": "…",
  "generated_at": "2026-12-23T00:00:00+00:00",
  "evidence_count": 2,
  "case_event_count": 5,
  "custody_event_count": 4,
  "items": [
    {
      "occurred_at": "2026-12-23T00:00:00+00:00",
      "source": "custody",
      "event_type": "ingested",
      "evidence_id": "…",
      "evidence_title": "Synthetic evidence",
      "actor_user_id": "…",
      "sequence": 1,
      "details": { "sha256": "…" },
      "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
      "event_hash": "…"
    }
  ]
}
```

The timeline is read-only and derived on each request. It merges:

- case events: `case_created`, `case_updated`, `status_changed`, `evidence_linked`, `evidence_unlinked`;
- custody events of the currently linked evidence records: `ingested`, `verified`, `accessed`, `exported`, `transferred`.

Items are sorted by `occurred_at` (UTC) ascending. Ties order case events before custody events, and custody events by `sequence`. Case events carry `source: "case"` and no hashes; custody events carry `source: "custody"`, their `sequence`, `prev_hash` and `event_hash` so a reader can inspect the chain. The timeline never includes evidence content. Unlinking an evidence record removes its custody events from future timelines; the unlink case event remains. Use `GET /api/v1/evidence/{evidence_id}/custody/verify` to verify a linked chain.

Case timeline events are stored in `case_events`. They are written by the API, not protected by PostgreSQL append-only triggers, and the timeline is not a separate hash chain. The tenant audit log records case mutations. Cross-tenant case identifiers return `404 case.not_found`.

### Case integrity check

`POST /api/v1/cases/{case_id}/integrity-check` → `200 CaseIntegrityReportOut`

Requires `evidence.verify` (owner, admin, reviewer, auditor) and is rate limited to 30 requests per 5 minutes per IP. The request has no body. The endpoint verifies every evidence record currently linked to the case:

1. Decrypts the stored original, re-computes SHA-256 and compares it with the recorded digest, exactly as `POST /api/v1/evidence/{id}/verify` does. Each check appends a `VERIFIED` custody event and an `evidence.verified` audit event (success or failure).
2. Recomputes the full custody hash chain and compares it with the stored head.
3. Writes one `case.integrity_checked` audit event with outcome `success` or `failure`, the report hash and the failed evidence ids.

The report is dated with `generated_at` (UTC) and includes `report_version`, case id, case number, case title, case status, actor id, counts (`evidence_count`, `verified_count`, `failed_count`), and one `evidence` entry per linked record:

- `evidence_id`, `title`, `content_type`, `sha256_digest`, `size_bytes`
- `original_preserved`, `digest_matches`, `computed_digest`, `failure_reason`, `verified_at`, `custody_event_id`
- `custody_valid`, `custody_checked_events`, `custody_head_sequence`, `custody_head_hash`, `custody_first_invalid_sequence`

`valid` is `true` only when every linked record is preserved, its digest matches and its custody chain verifies. A case with no linked evidence returns `valid: true` with zero counts. Originals are never changed and the response never includes evidence content.

`report_hash` is SHA-256 over canonical JSON of the report object without `report_hash`. Canonical JSON uses sorted keys, compact separators (`,` and `:`) and UTF-8 without ASCII escaping. The hash is computed over the serialized response values, so a recipient can recompute it from the returned JSON. The hash is unkeyed and detects later edits to the report; the audit event binds the report hash to the workspace audit chain.

### Case permissions and error codes

`case.read` allows listing, reading, viewing linked evidence and the timeline. `case.manage` allows creating, updating, linking and unlinking. `evidence.verify` allows the case integrity check because it decrypts and verifies originals. Owners, admins and analysts have `case.manage`; owners, admins, reviewers and auditors have `evidence.verify`.

| HTTP | Code | Meaning |
| --- | --- | --- |
| 404 | `case.not_found` | Case missing or outside tenant scope |
| 404 | `case.evidence_link_not_found` | Evidence is not linked to this case |
| 409 | `case.number_taken` | Case number already used in this tenant |
| 409 | `case.evidence_already_linked` | Evidence record is already linked to this case |

## Signed integrity checkpoints

The audit and custody chains use unkeyed SHA-256 hashes. A database administrator can rewrite a chain and recompute its hashes. Signed checkpoints close this gap: each checkpoint copies the workspace audit chain head and every evidence custody head, hashes the copy and signs it with the checkpoint key. Checkpoint files are stored in a separate directory, not in the database.

`POST /api/v1/checkpoints` → `201 CheckpointDocumentOut`

Requires `audit.verify` (owner, admin, auditor) and is rate limited to 60 requests per 5 minutes per IP. The request has no body. The API writes the checkpoint file, then appends an `integrity.checkpoint_created` audit event in the same database transaction. The checkpoint therefore anchors the audit chain just before that event. Sequence numbers start at 1 for each workspace; each checkpoint links to the previous checkpoint hash.

```json
{
  "version": 1,
  "sequence": 1,
  "checkpoint_id": "…",
  "tenant_id": "…",
  "created_at": "2026-12-25T00:00:00+00:00",
  "previous_checkpoint_hash": null,
  "audit": { "sequence": 3, "hash": "…" },
  "custody_evidence_count": 1,
  "custody_heads_digest": "…",
  "custody_heads": [
    { "evidence_id": "…", "sequence": 1, "hash": "…" }
  ],
  "signing_key_id": "checkpoint-hmac-sha256-v1",
  "checkpoint_hash": "…",
  "signature": "…"
}
```

- `checkpoint_hash` is SHA-256 over canonical JSON of the document without `checkpoint_hash` and `signature`.
- `signature` is HMAC-SHA256 over `checkpoint_hash`, keyed with `DHARMA_CHECKPOINT_KEY`. When that variable is unset, the key is derived from `DHARMA_MASTER_KEY` with HMAC-SHA256 and the context string `dharma-trace:checkpoint-signing-key:v1`.
- `custody_heads_digest` is SHA-256 over the canonical JSON list of `custody_heads`.
- `custody_heads` lists every evidence record in the workspace, sorted by evidence id, with its custody head sequence and hash. Evidence without events has sequence 0 and the genesis hash (`"0" * 64`).
- Files are written once with exclusive create. Existing checkpoints are never overwritten through the API.

`GET /api/v1/checkpoints` → `200 { "items": [CheckpointDocumentOut...] }`

Requires `audit.read`. Returns the workspace checkpoints in ascending sequence order. A file that cannot be read returns `500 checkpoint.store_unreadable`.

`GET /api/v1/checkpoints/verify` → `200 CheckpointVerifyResponse`

Requires `audit.verify` and is rate limited to 30 requests per 5 minutes per IP. This is a read-only action; it records no new events.

```json
{
  "valid": true,
  "checkpoint_count": 2,
  "latest_checkpoint_sequence": 2,
  "latest_checkpoint_hash": "…",
  "generated_at": "2026-12-25T00:00:00+00:00",
  "issues": []
}
```

Verification checks, in order:

1. Every file has the expected format, belongs to the workspace and is in sequence order.
2. Each checkpoint links to the previous checkpoint hash, its document hash matches, and its signature matches the checkpoint key.
3. The custody count and custody heads digest match the listed heads.
4. Later checkpoints never move the audit head or an evidence custody head backwards, never change the hash at the same sequence, and never drop an evidence head listed in an earlier checkpoint.
5. The current audit chain verifies, and the audit event at the latest checkpoint's anchored sequence still has the anchored hash.
6. Every evidence record in the latest checkpoint still exists, and its custody head or the custody event at the anchored sequence still matches the anchored hash. Each anchored custody chain also passes `custody/verify`.

Issue codes: `checkpoint_unreadable`, `no_checkpoints`, `checkpoint_invalid`, `tenant_mismatch`, `sequence_invalid`, `chain_broken`, `hash_mismatch`, `signature_invalid`, `custody_count_mismatch`, `custody_digest_mismatch`, `audit_rollback`, `audit_head_mismatch`, `custody_rollback`, `custody_head_mismatch`, `custody_head_missing`, `audit_chain_invalid`, `audit_history_rewritten`, `evidence_missing`, `custody_history_rewritten`, `custody_chain_invalid`. Each issue has `code`, `checkpoint_sequence`, `evidence_id` (for custody issues) and a short `detail`. A workspace with no checkpoints returns `valid: false` with `no_checkpoints`.

The check uses existing permissions: `audit.read` lists checkpoints, `audit.verify` creates and verifies them. Evidence ingested after the latest checkpoint is not covered until the next checkpoint is written.

| HTTP | Code | Meaning |
| --- | --- | --- |
| 409 | `checkpoint.conflict` | Another checkpoint was written at the same time; try again |
| 500 | `checkpoint.store_unreadable` | A stored checkpoint file cannot be read |

## Scheduled checkpoints and alerts

Checkpoints do not depend on someone calling the API by hand. The API package includes a maintenance command that creates one signed checkpoint for every active workspace, verifies all checkpoints, and raises an alert when verification fails.

```bash
cd apps/api
# Run one cycle (for cron, systemd timer, Kubernetes CronJob or a task scheduler)
./.venv/Scripts/python.exe -m dharma_trace.cli checkpoints run --once
# Run continuously with the configured interval
./.venv/Scripts/python.exe -m dharma_trace.cli checkpoints run --interval 3600
# Limit a cycle to one or more workspaces
./.venv/Scripts/python.exe -m dharma_trace.cli checkpoints run --once --tenant-slug example-fiu
```

The installed `dharma-trace` console script exposes the same commands. `--interval` defaults to `DHARMA_CHECKPOINT_INTERVAL_SECONDS` (3600 seconds). Every cycle prints one JSON object with `event: "checkpoint_cycle"`, `cycle_id`, `ok` and one result per workspace (`checkpoint_created`, `checkpoint_sequence`, `verify_valid`, `issue_codes`, `alert_id`, `alert_occurrences`, `alert_delivery`, `alerts_resolved`, error codes). `--once` exits `0` when every workspace succeeded and `1` when any workspace failed. Continuous mode stops on `SIGTERM` or `SIGINT`.

Per workspace, each cycle:

1. Creates the next signed checkpoint file and appends `integrity.checkpoint_created` with `actor_type: "system"` and a `checkpoint-job-...` request ID.
2. Verifies all checkpoint files and reconciles the latest checkpoint with the database.
3. On failure, creates or updates one open alert for the workspace. On success, resolves any open health alert and appends `integrity.alert_resolved`.

### Integrity alerts

An alert has `code` (`checkpoint_verification_failed`), `severity` (`critical`), `summary`, `details` (issue codes, issues, checkpoint count and latest checkpoint sequence/hash), `recipient_user_ids`, `recipient_emails`, `delivery`, `occurrences`, `created_at`, `last_seen_at` and `resolved_at`. Recipients are the active workspace members with role `owner` or `auditor`, captured when the alert is created or updated.

While the same issue codes keep failing, the job updates the open alert (`occurrences` increases) instead of creating duplicates. Alerts are stored in the database for in-app review. Delivery also tries these optional channels:

- Email to the recipient addresses when `DHARMA_SMTP_HOST` and `DHARMA_SMTP_FROM` are set (`DHARMA_SMTP_PORT`, `DHARMA_SMTP_USERNAME`, `DHARMA_SMTP_PASSWORD`, `DHARMA_SMTP_STARTTLS`, `DHARMA_ALERT_TIMEOUT_SECONDS`).
- JSON webhook `POST` to `DHARMA_ALERT_WEBHOOK_URL` with `event: "integrity_alert"`, alert id, workspace id/slug, summary, occurrences and details.

`delivery` records `in_app: "stored"` and each channel as `sent`, `failed` or `skipped`. A failed email or webhook never discards the stored alert. Alert content never includes evidence bytes, passwords, tokens or key material.

`GET /api/v1/integrity-alerts?limit=50&include_resolved=true` → `200 { "items": [IntegrityAlertOut...], "has_more": false }`

Requires `integrity.alert.read` (owner and auditor only). Results are newest first. `include_resolved=false` returns only open alerts. `integrity.alert_raised` and `integrity.alert_updated` are audit events with outcome `failure`; `integrity.alert_resolved` has outcome `success`.

Limits: the job runs as a separate process. With the default local checkpoint store, run it on the same host or shared volume as the API, or point both at shared storage. Delivery is at-least-once while a failure repeats. Email needs a working SMTP relay and a sender address; webhook delivery needs outbound HTTPS access.

## Future API surface (not implemented)

Intelligence (`/indicators`), financial (`/transactions`), campaign (`/campaigns`), AI (`/models`) and exchange (`/exchange`) resources remain future work. TAXII 2.1 collections and STIX 2.1 object endpoints belong to Phase 7. Do not design clients against non-existent paths.
