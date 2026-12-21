# DHARMA TRACE — Disaster Recovery

Status: Runbook draft. No restore drill has been performed yet.

## Objectives

- Protect audit history, tenant isolation and key integrity.
- Restore the control plane without leaking data across tenants.
- Preserve evidence that a compromise or outage occurred.

## Backups

- Take regular PostgreSQL backups, including point-in-time recovery if available.
- Back up the wrapped tenant keys in the same database backup. Do not back up unwrapped keys.
- Back up Redis only if rate-limit state matters; it is not a system of record.
- Keep backup copies under the same residency and access rules as the primary database.

## Key loss

- If the environment master key is lost, every wrapped tenant DEK is unrecoverable. This is a total data-loss event for future encrypted evidence.
- If `DHARMA_JWT_SECRET` is lost or rotated, all access tokens become invalid. Refresh sessions remain valid and users can sign in again.
- If `DHARMA_MFA_KEY` is lost, encrypted TOTP seeds are unrecoverable. Affected users must disable and re-enrol MFA with password and recovery codes where available.

## Restore procedure

1. Stop API traffic.
2. Restore PostgreSQL to a clean instance.
3. Run migrations if the restored schema is behind the target version.
4. Start the API with the same master key and JWT secret used before the incident.
5. Verify tenant counts, key metadata and audit-chain verification for representative workspaces.
6. Revoke sessions if the incident involved credential compromise.
7. Record the restore and verification result.

## Audit protection during incidents

- Export audit verification results to independent storage before making changes.
- If tampering is suspected, preserve the database and logs, then investigate from a copy.
- Do not update or delete audit events. They are append-only by trigger in PostgreSQL.

## Gaps

- No automated backup job.
- No tested restore drill.
- No external audit checkpoint implementation.
- No key rotation automation.
