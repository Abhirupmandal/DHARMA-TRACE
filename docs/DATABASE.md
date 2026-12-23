# DHARMA TRACE — Database Schema (Phase 1 and Phase 2 evidence)

Revision: Alembic `810ee25ed36a` (`phase 1 control plane`) added the Phase 1 tables. Phase 2 adds `b2c3d4e5f6a7` (evidence ingestion and storage), `c3d4e5f6a7b8` (evidence case reference), `d4e5f6a7b8c9` (custody event hash chain and append-only triggers) and `e5f6a7b8c9d0` (cases, evidence links and case timeline events). Engine: SQLAlchemy 2.0 with PostgreSQL (`psycopg` 3) in deployment; SQLite is used only for local tests and development.

All timestamps use the custom `UTCDateTime` type: PostgreSQL stores `timestamptz`, values are normalised to UTC, and SQLite results are re-tagged as UTC on read. Enums are stored as constrained strings (`native_enum=False`) so the schema remains portable and migrations are simpler.

## Entity overview

```text
tenants 1 ─── * tenant_keys
   │
   ├── * memberships * ─── 1 users
   ├── * invitations
   ├── * auth_sessions 1 ─── * refresh_tokens
   ├── 1 audit_heads
   └── * audit_events

users 1 ─── * recovery_codes
```

`users` is a global identity table. Tenant access exists only through an active `memberships` row. A user can hold different roles in different tenants.

## Tables

### `tenants`
Institution workspace.

| Column | Type | Rules |
| --- | --- | --- |
| `id` | UUID | PK |
| `slug` | varchar(63) | Unique, indexed, lowercase workspace address |
| `name` | varchar(200) | Display name |
| `jurisdiction` | varchar(2) | ISO 3166-1 alpha-2 code |
| `status` | enum `tenant_status` | `active`, `suspended` |
| `created_at`, `updated_at` | timestamptz | UTC |

### `tenant_keys`
Wrapped per-tenant data-encryption keys. Raw DEKs are never stored.

| Column | Type | Rules |
| --- | --- | --- |
| `id` | UUID | PK |
| `tenant_id` | UUID | FK → tenants, `ON DELETE RESTRICT`, indexed |
| `version` | integer | Unique with `tenant_id` |
| `wrapped_dek` | bytea | Nonce + AES-256-GCM ciphertext of the 32-byte DEK |
| `algorithm` | varchar(40) | `AES-256-GCM` |
| `kek_id` | varchar(64) | Master-key identifier (`env-v1` in Phase 1) |
| `status` | enum `key_status` | `active`, `retired` |
| `created_at` | timestamptz | UTC |
| `retired_at` | timestamptz | Nullable |

AAD format: `dharma-trace:tenant-dek:v1:{tenant_id}:{version}`. One active key per tenant is maintained by service logic, not a partial unique index.

### `users`
Global account identity.

| Column | Type | Rules |
| --- | --- | --- |
| `id` | UUID | PK |
| `email` | varchar(320) | Unique, indexed, stored lowercase |
| `full_name` | varchar(200) | Display name |
| `password_hash` | varchar(255) | Argon2id encoded hash |
| `status` | enum `user_status` | `active`, `disabled` |
| `mfa_enabled` | boolean | TOTP active |
| `mfa_secret_encrypted` | bytea | Active TOTP seed, AES-256-GCM, nullable |
| `mfa_pending_secret_encrypted` | bytea | Enrolment seed before activation, nullable |
| `mfa_last_used_step` | integer | Last accepted TOTP 30-second step, nullable |
| `failed_login_attempts` | integer | Reset on success or when a lock expires |
| `locked_until` | timestamptz | Lockout expiry, nullable |
| `last_login_at` | timestamptz | Nullable |
| `created_at`, `updated_at` | timestamptz | UTC |

MFA state is account-global, not per tenant. Sessions created after MFA verification are tenant-specific.

### `memberships`
Links a user to a tenant with a role and status.

| Column | Type | Rules |
| --- | --- | --- |
| `id` | UUID | PK |
| `tenant_id` | UUID | FK → tenants, `RESTRICT`, indexed |
| `user_id` | UUID | FK → users, `RESTRICT`, indexed |
| `role` | enum `role` | `owner`, `admin`, `analyst`, `reviewer`, `auditor` |
| `status` | enum `membership_status` | `active`, `suspended` |
| `invited_by_user_id` | UUID | FK → users, `SET NULL`, nullable |
| `created_at`, `updated_at` | timestamptz | UTC |

Constraints: unique `(tenant_id, user_id)`; index `(tenant_id, status)`.

### `invitations`
Single-use, expiring membership invitations.

| Column | Type | Rules |
| --- | --- | --- |
| `id` | UUID | PK |
| `tenant_id` | UUID | FK → tenants, `RESTRICT`, indexed |
| `email` | varchar(320) | Normalised lowercase, invitee email |
| `role` | enum `invitation_role` | Assignable roles (owner rejected by service/schema) |
| `token_hash` | varchar(64) | Unique SHA-256 of full scoped token |
| `invited_by_user_id` | UUID | FK → users, `SET NULL`, nullable |
| `expires_at` | timestamptz | Default now + 72 hours |
| `accepted_at`, `revoked_at` | timestamptz | Nullable |
| `created_at` | timestamptz | UTC |

Index: `(tenant_id, email)`.

### `auth_sessions`
One sign-in for a user in a tenant. Every authenticated request checks this row.

| Column | Type | Rules |
| --- | --- | --- |
| `id` | UUID | PK; referenced by access token `sid` |
| `tenant_id` | UUID | FK → tenants, `RESTRICT`, indexed |
| `user_id` | UUID | FK → users, `RESTRICT`, indexed |
| `amr` | varchar(64) | Comma-separated methods, e.g. `pwd,otp` |
| `expires_at` | timestamptz | Absolute session expiry (30-day default) |
| `revoked_at` | timestamptz | Nullable |
| `revoked_reason` | varchar(120) | `logout`, `membership_suspended`, `refresh_token_reuse`, `revoked_by_user`, `mfa_disabled`, etc. |
| `ip_address` | varchar(45) | Request peer address |
| `user_agent` | varchar(300) | Truncated |
| `created_at`, `last_used_at` | timestamptz | UTC |

Indexes: `(tenant_id, user_id)`, `(tenant_id, revoked_at)`.

### `refresh_tokens`
Rotating refresh tokens. Raw values are never stored.

| Column | Type | Rules |
| --- | --- | --- |
| `id` | UUID | PK |
| `session_id` | UUID | FK → auth_sessions, `ON DELETE CASCADE`, indexed |
| `tenant_id` | UUID | FK → tenants, `RESTRICT`, indexed |
| `user_id` | UUID | FK → users, `RESTRICT`, indexed |
| `token_hash` | varchar(64) | Unique SHA-256 of full token (`<tenant_uuid>.<secret>`) |
| `expires_at` | timestamptz | Bounded by session absolute expiry |
| `used_at` | timestamptz | Set when rotated; a second use triggers reuse handling |
| `revoked_at` | timestamptz | Nullable |
| `replaced_by_token_id` | UUID | Self-FK, `SET NULL` |
| `created_at` | timestamptz | UTC |

### `recovery_codes`
Single-use MFA recovery codes. Account-scoped, not tenant-scoped.

| Column | Type | Rules |
| --- | --- | --- |
| `id` | UUID | PK |
| `user_id` | UUID | FK → users, `ON DELETE CASCADE`, indexed |
| `code_hash` | varchar(64) | SHA-256 of `user_id:normalised_code` |
| `used_at` | timestamptz | Nullable |
| `created_at` | timestamptz | UTC |

### `audit_heads`
One chain head per tenant; serialises sequence allocation with a row lock.

| Column | Type | Rules |
| --- | --- | --- |
| `tenant_id` | UUID | PK, FK → tenants, `RESTRICT` |
| `last_sequence` | integer | Starts at 0 |
| `last_hash` | varchar(64) | Starts at `"0" * 64` (genesis) |
| `updated_at` | timestamptz | UTC |

### `audit_events`
Append-only, hash-chained audit records. Tenant-scoped.

| Column | Type | Rules |
| --- | --- | --- |
| `id` | UUID | PK |
| `tenant_id` | UUID | FK → tenants, `RESTRICT`, indexed |
| `sequence` | integer | Unique with `tenant_id`; starts at 1 per tenant |
| `actor_user_id` | UUID | FK → users, `SET NULL`, nullable |
| `actor_type` | varchar(20) | `user`, `system`, `anonymous` |
| `action` | varchar(100) | Stable dotted name, e.g. `member.invited` |
| `resource_type` | varchar(80) | e.g. `tenant`, `auth_session`, `member`, `permission` |
| `resource_id` | varchar(80) | String form of UUID, nullable |
| `outcome` | enum `audit_outcome` | `success`, `failure`, `denied` |
| `ip_address` | varchar(45) | Nullable |
| `user_agent` | varchar(300) | Nullable |
| `request_id` | varchar(64) | Correlates with logs and response header |
| `details` | json | Non-secret metadata; must never contain passwords or raw tokens |
| `occurred_at` | timestamptz | UTC |
| `prev_hash` | varchar(64) | Previous event hash, or genesis for sequence 1 |
| `event_hash` | varchar(64) | SHA-256 of previous hash + newline + canonical payload |

Index: `(tenant_id, occurred_at)`.

## Audit hash chain

`compute_event_hash` builds the payload with keys sorted, compact JSON separators and `default=str`; `occurred_at` is normalised to UTC ISO 8601 and the stored `details` value is round-tripped through canonical JSON so the hashed value equals the stored value.

```text
event_hash = SHA256( prev_hash + "\n" + canonical_json({
  tenant_id, sequence, occurred_at, actor_user_id, actor_type,
  action, resource_type, resource_id, outcome, ip_address,
  user_agent, request_id, details, prev_hash
}) )
```

Verification walks events in ascending sequence and checks: sequence starts at 1 and increments; `prev_hash` equals the previous computed hash; recomputed hash equals `event_hash`; the final computed hash and event count equal the stored `audit_heads` row. Results return `valid`, `checked_events`, `first_invalid_sequence`, `head_sequence` and `computed_last_hash`. A tampered payload and a mismatched length/head are both detected.

The hash chain is unkeyed. A database administrator who can rewrite every event and the head can recompute a consistent chain. External signed checkpoints are not implemented in Phase 1.

## PostgreSQL row-level security

The migration enables and forces RLS on: `tenant_keys`, `memberships`, `invitations`, `auth_sessions`, `refresh_tokens`, `audit_heads`, `audit_events`.

Each table gets policy `tenant_isolation`:

```sql
USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
```

`users`, `tenants` and `recovery_codes` are not RLS-protected: users/tenants are needed for pre-context lookup, and recovery codes are account-global. Application scoping remains mandatory for every query.

The API binds transactions with `SELECT set_config('app.tenant_id', :tenant_id, true)` in `db.set_tenant_context`. Transaction-local scope means pooled connections never carry a tenant to the next borrower. Opaque refresh and invitation tokens start with `<tenant_uuid>.`, allowing the API to set the tenant before reading the RLS-protected token row. Tenant context is also set inside the audit service and key services as a safety net.

**Enforcement requirement**: RLS is bypassed for PostgreSQL superusers and roles with `BYPASSRLS`. Table owners bypass RLS unless `FORCE ROW LEVEL SECURITY` is set; the migration sets it, so owners are also constrained. The local Compose stack uses the PostgreSQL superuser as the application user for convenience, so RLS is not an effective second layer there. Production must run the API as a non-superuser, `NOBYPASSRLS` role, with migrations performed by a separate owner/migrator role.

## PostgreSQL triggers

The migration creates `dharma_trace_audit_immutable()` and two triggers on `audit_events`:

- `audit_events_no_update_delete` — `BEFORE UPDATE OR DELETE FOR EACH ROW`
- `audit_events_no_truncate` — `BEFORE TRUNCATE FOR EACH STATEMENT`

Both raise an exception. Application code has no update or delete path for audit events. A superuser can still disable triggers; this is part of the residual risk around database operators.

## Phase 2 evidence tables

### `evidence_records`
Tenant-scoped metadata for one evidence original. Bytes are stored encrypted in the evidence object store, never in PostgreSQL.

| Column | Type | Rules |
| --- | --- | --- |
| `id` | UUID | PK |
| `tenant_id` | UUID | FK → tenants, `RESTRICT`, indexed |
| `title` | varchar(200) | Display title |
| `content_type` | varchar(120) | Declared content type |
| `size_bytes` | integer | Plaintext size |
| `sha256_digest` | varchar(64) | Server-computed SHA-256 of plaintext |
| `storage_uri` | varchar(500) | Opaque tenant-scoped object URI |
| `storage_key_version` | integer | Tenant DEK version used at ingest |
| `original_preserved` | boolean | Constant `true` in the standards schema |
| `status` | enum `evidence_status` | `active`, `archived` |
| `metadata_json` | json | Non-secret caller metadata |
| `handling_classification` | varchar(64) | Nullable |
| `case_reference` | varchar(120) | Nullable free-text ingest metadata; authoritative links live in `case_evidence_links` |
| `created_by_user_id` | UUID | FK → users, `SET NULL`, nullable |
| `created_at`, `updated_at` | timestamptz | UTC |

Constraints: unique `(tenant_id, sha256_digest)`; indexes `(tenant_id, created_at)` and `(tenant_id, case_reference)`.

### `evidence_custody_events`
Append-only, hash-chained custody events for each evidence record. Tenant-scoped.

| Column | Type | Rules |
| --- | --- | --- |
| `id` | UUID | PK |
| `tenant_id` | UUID | FK → tenants, `RESTRICT`, indexed |
| `evidence_id` | UUID | FK → evidence_records, `RESTRICT`, indexed |
| `sequence` | integer | Starts at 1 per evidence record |
| `event_type` | enum `custody_event_type` | `ingested`, `accessed`, `verified`, `exported`, `transferred` |
| `actor_user_id` | UUID | FK → users, `SET NULL`, nullable |
| `occurred_at` | timestamptz | UTC |
| `details` | json | Non-secret event details; never file content |
| `prev_hash` | varchar(64) | Previous event hash, or genesis `"0" * 64` |
| `event_hash` | varchar(64) | SHA-256 of `prev_hash + "\n" + canonical payload` |

Constraints: unique `(tenant_id, evidence_id, sequence)`; index `(tenant_id, evidence_id)`.

### `evidence_custody_heads`
One chain head per evidence record. Locked during append to allocate sequence numbers and update the head hash.

| Column | Type | Rules |
| --- | --- | --- |
| `evidence_id` | UUID | PK, FK → evidence_records, `RESTRICT` |
| `tenant_id` | UUID | FK → tenants, `RESTRICT`, indexed |
| `last_sequence` | integer | Starts at 0 before the first event |
| `last_hash` | varchar(64) | Last event hash, or genesis |
| `updated_at` | timestamptz | UTC |

## Phase 2 case tables (DT-033)

### `cases`
Tenant-scoped investigation case. Does not hold evidence bytes.

| Column | Type | Rules |
| --- | --- | --- |
| `id` | UUID | PK |
| `tenant_id` | UUID | FK → tenants, `RESTRICT`, indexed |
| `case_number` | varchar(60) | Unique per tenant |
| `title` | varchar(200) | Display title |
| `description` | text | Nullable |
| `classification` | varchar(64) | Nullable |
| `status` | enum `case_status` | `open`, `under_review`, `closed` |
| `created_by_user_id` | UUID | FK → users, `SET NULL`, nullable |
| `closed_at` | timestamptz | Set when status becomes `closed`, cleared on reopen |
| `created_at`, `updated_at` | timestamptz | UTC |

Constraints: unique `(tenant_id, case_number)`; indexes `(tenant_id, status)` and `(tenant_id, created_at)`.

### `case_evidence_links`
Connects one case to one evidence record inside the same tenant.

| Column | Type | Rules |
| --- | --- | --- |
| `id` | UUID | PK |
| `tenant_id` | UUID | FK → tenants, `RESTRICT`, indexed |
| `case_id` | UUID | FK → cases, `RESTRICT`, indexed |
| `evidence_id` | UUID | FK → evidence_records, `RESTRICT`, indexed |
| `linked_by_user_id` | UUID | FK → users, `SET NULL`, nullable |
| `note` | varchar(500) | Nullable |
| `linked_at` | timestamptz | UTC |

Constraints: unique `(tenant_id, case_id, evidence_id)`; indexes `(tenant_id, case_id)` and `(tenant_id, evidence_id)`.

### `case_events`
Case lifecycle events used to rebuild the case timeline. No evidence bytes or file content.

| Column | Type | Rules |
| --- | --- | --- |
| `id` | UUID | PK |
| `tenant_id` | UUID | FK → tenants, `RESTRICT`, indexed |
| `case_id` | UUID | FK → cases, `RESTRICT`, indexed |
| `event_type` | enum `case_event_type` | `case_created`, `case_updated`, `status_changed`, `evidence_linked`, `evidence_unlinked` |
| `actor_user_id` | UUID | FK → users, `SET NULL`, nullable |
| `evidence_id` | UUID | FK → evidence_records, `SET NULL`, nullable |
| `occurred_at` | timestamptz | UTC |
| `details` | json | Non-secret event details |

Index: `(tenant_id, case_id, occurred_at)`.

### Timeline reconstruction

The timeline is derived on read by `services/cases.py:reconstruct_timeline`. It merges `case_events` for the case with `evidence_custody_events` for the currently linked evidence records. Items are sorted by `occurred_at` UTC ascending; ties put case events before custody events and order custody events by `sequence`. The timeline is not stored and is not a hash chain of its own; each custody item keeps its `sequence`, `prev_hash` and `event_hash` so the chain can be verified with the custody verify endpoint. Case events are written by the API only and have no PostgreSQL append-only trigger; case mutations also append audit events. Unlinking evidence removes its custody events from future timelines while the unlink event remains.

## Custody hash chain

`services/custody.py` builds the canonical payload with sorted keys, compact JSON separators and `default=str`; `occurred_at` is normalised to UTC ISO 8601 and `details` is round-tripped through canonical JSON so the hashed value equals the stored value.

```text
event_hash = SHA256( prev_hash + "\n" + canonical_json({
  tenant_id, evidence_id, sequence, occurred_at,
  event_type, actor_user_id, details, prev_hash
}) )
```

Appends lock the `evidence_records` row and the `evidence_custody_heads` row on PostgreSQL, then increment `last_sequence` and advance `last_hash`. Verification walks events in ascending sequence for one evidence record and checks: sequence starts at 1 and increments; `prev_hash` equals the previous computed hash; recomputed hash equals `event_hash`; the final computed hash and event count equal the stored head. Results return `valid`, `checked_events`, `first_invalid_sequence`, `head_sequence` and `computed_last_hash`. A tampered event, broken link, deleted trailing event or mismatched head is detected.

Like the audit chain, the custody hash chain is unkeyed. External signed custody checkpoints are not implemented yet.

## PostgreSQL custody triggers

Migration `d4e5f6a7b8c9` creates `dharma_trace_custody_immutable()` and two triggers on `evidence_custody_events`:

- `evidence_custody_events_no_update_delete` — `BEFORE UPDATE OR DELETE FOR EACH ROW`
- `evidence_custody_events_no_truncate` — `BEFORE TRUNCATE FOR EACH STATEMENT`

Both raise an exception with `evidence_custody_events is append-only`. On SQLite, the same migration creates `evidence_custody_events_no_update` and `evidence_custody_events_no_delete` triggers that call `RAISE(ABORT, ...)` for development and test parity. Application code has no update or delete path for custody events. A superuser can still disable triggers; this is part of the residual risk around database operators.

The migration also enables and forces RLS on `evidence_custody_heads` (and `evidence_records` and `evidence_custody_events` were already covered by `b2c3d4e5f6a7`) with the same `tenant_isolation` policy. Migration `e5f6a7b8c9d0` enables and forces the same policy on `cases`, `case_evidence_links` and `case_events`.

## Migration operations

```bash
cd apps/api
# environment must provide DHARMA_DATABASE_URL, DHARMA_JWT_SECRET, DHARMA_MASTER_KEY, DHARMA_MFA_KEY
python -m alembic upgrade head
python -m alembic downgrade base
python -m alembic upgrade head
```

- Revision file: `alembic/versions/810ee25ed36a_phase_1_control_plane.py`.
- PostgreSQL-only DDL is guarded by `op.get_bind().dialect.name == "postgresql"`, so SQLite upgrade/downgrade works.
- Executed in this build environment: upgrade → downgrade → upgrade on SQLite (all exit 0), plus upgrade head on PostgreSQL 16 through the opt-in integration tests (`tests/test_postgres_integration.py`). Those tests create a temporary database and restricted runtime role, verify RLS on every tenant-scoped table and verify the append-only `audit_events` and `evidence_custody_events` triggers.
- The migration is not a substitute for backups. Take a backup before applying in any shared environment.

## Retention and deletion

- Phase 1 stores identity, membership, session and audit metadata only; Phase 2 adds evidence metadata, custody events, cases, evidence links and case timeline events. Evidence bytes stay in the encrypted tenant object store. There is still no delete workflow for evidence, custody events, cases or case events; legal hold and retention handling remain future work.
- Foreign keys use `RESTRICT` for tenant/user ownership to prevent accidental cascade loss of audit history. `recovery_codes` and `refresh_tokens` cascade on session/user deletion paths.
- No tenant deletion, member deletion, account deletion or audit retention job exists in Phase 1. Retention metadata (`retention_days`) exists only in the standards schemas and is not enforced by the API.
- Future deletion workflows must consider legal holds, audit retention duties and backup copies. Do not hard-delete an institution's audit trail without a documented legal and governance decision.

## Schema change rules

1. Add a new Alembic revision; never edit a merged revision.
2. Tenant-owned tables require `tenant_id`, an index, RLS enable/force/policy and service-level scoping.
3. Avoid destructive changes without a documented migration and rollback plan.
4. Update this document and `ARCHITECTURE.md` with the change.
