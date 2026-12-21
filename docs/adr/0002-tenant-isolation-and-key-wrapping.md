# ADR 0002: Tenant Isolation and Key Wrapping

Status: Accepted (Phase 1).

## Context

The platform must serve many institutions with strict separation. Frontend permissions alone are not enough. Database row-level security can help, but it is not enough by itself and is bypassed by superusers.

## Decision

Use three layers together:

1. Application-level tenant scoping in every service query, with the tenant taken from the authenticated session.
2. PostgreSQL RLS policies on tenant-owned tables, bound with a transaction-local `app.tenant_id` setting.
3. A wrapped, per-tenant 256-bit DEK for any future encrypted data, with AES-256-GCM and associated data bound to tenant ID and key version.

Opaque tokens carry a non-secret tenant prefix so refresh and invitation lookups can bind the transaction before reading the token row.

## Consequences

- Cross-tenant access returns 404 or empty data.
- RLS is a second layer, not the only control.
- Production must use a non-superuser, non-owner, `NOBYPASSRLS` runtime role.
- The master key remains an environment secret in Phase 1. A KMS/HSM integration comes later.
- Retired key versions remain so old data can still be decrypted.
