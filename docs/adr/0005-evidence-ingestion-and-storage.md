# ADR 0005 — Evidence ingestion and storage interfaces (Phase 2)

**Status:** Proposed (Phase 2 design, December 2026)

## Context

Phase 1 provides tenant isolation, wrapped per-tenant DEKs, RBAC, audit chaining and
rate limiting, but stores no evidence. Phase 2 introduces evidence originals, their
integrity (SHA-256), original preservation, metadata, provenance and chain of
custody. The evidence storage must remain strictly tenant-isolated and must never
leak across tenants or bypass the Phase 1 key wrapping.

## Decision

1. **Storage interface.** Evidence bytes are stored through an `EvidenceObjectStore`
   interface with `put`, `get`, `exists` and `delete`. The interface is
   tenant-scoped: every method takes `tenant_id` and the storage URI is derived
   from `tenant_id` and `evidence_id`. A local filesystem implementation is used
   for development and tests; production will use a tenant-isolated object store
   behind the same interface.

2. **Encryption at rest.** Plaintext bytes are encrypted with the tenant's active
   DEK using AES-256-GCM (`SecretBox`) before they reach the store. The store
   only ever handles ciphertext. Associated data binds the ciphertext to
   `tenant_id`, `evidence_id` and key version, so a ciphertext cannot be replayed
   under another tenant or evidence record.

3. **Integrity.** SHA-256 is computed over the plaintext before encryption and
   stored in `evidence_records.sha256_digest`. Verification re-reads and decrypts
   the stored object and recomputes the digest. `original_preserved` is a
   constant `true` in the standards schema and is recorded on the row.

4. **Metadata in the control plane, bytes outside it.** `evidence_records` holds
   metadata, content address, size, content type, storage reference and handling
   classification. Raw bytes never enter PostgreSQL. This keeps the control plane
   small and avoids tenant data in shared query surfaces.

5. **Chain of custody.** `evidence_custody_events` is an append-only,
   tenant-scoped table recording who touched an evidence original and when. Events
   are never updated or deleted. A custody event is appended at ingest time.

6. **Audit.** Every ingest appends an `evidence.ingested` event to the tenant's
   hash-chained audit log in the same transaction as the metadata write, so the
   audit trail and the evidence record cannot diverge.

7. **RBAC.** New permissions `evidence.read`, `evidence.ingest` and
   `evidence.verify` are added. Owners and admins may ingest and verify; analysts
   may ingest; reviewers and auditors may read and verify.

## Consequences

- The `EnvelopeKeyManager` seam from Phase 1 is reused; no new key material is
  introduced.
- Storage implementations can be swapped without changing the ingestion service.
- Evidence bytes are encrypted even in development storage, which reduces the risk
  of accidental exposure.
- A failed ingest must roll back the stored object; the service deletes it on
  error before raising.
- Retired DEK versions remain available for decryption, so evidence ingested
  under an old key version stays readable after rotation. Re-encryption of old
  evidence is deferred to a later phase.

## Alternatives considered

- Storing evidence bytes directly in PostgreSQL: rejected, because it mixes
  tenant payloads into the control plane and complicates backups and RLS.
- A single shared bucket with tenant prefixes: rejected, because it relies on
  application checks alone; the interface keeps tenants physically separate.