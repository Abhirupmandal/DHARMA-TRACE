# ADR 0005 — Evidence ingestion and storage interfaces (Phase 2)

**Status:** Accepted (Phase 2 implementation, December 2026; updated for DT-031)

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
   are hash-chained per evidence record: `sequence` starts at 1, `prev_hash` links
   to the prior `event_hash` (genesis `"0" * 64` for the first event), and
   `event_hash` covers the canonical event payload. A locked per-evidence head row
   in `evidence_custody_heads` tracks the last sequence and hash so concurrent
   appends stay ordered and deleted trailing events are detectable. Events are
   never updated or deleted; PostgreSQL triggers reject `UPDATE`, `DELETE` and
   `TRUNCATE` on `evidence_custody_events`. A custody event is appended at ingest
   time, on verification and when an analysis copy is created.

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

## DT-031 implementation notes

- **Original immutability.** `LocalEncryptedEvidenceStore.put` writes originals with exclusive create (`O_CREAT | O_EXCL`). A second write to an existing URI raises `FileExistsError`; the API never exposes an overwrite or update path for evidence bytes.
- **Storage manifests and read-back.** Every stored object (original or analysis copy) gets a SHA-256 manifest sidecar written with exclusive create. Reads recompute the SHA-256 of the stored bytes and reject a mismatch or missing manifest with `EvidenceIntegrityError`. Ingest also reads back and decrypts the stored object before committing metadata; a read-back failure deletes the object and returns `evidence.integrity_check_failed`.
- **Verification records events.** Verification now always appends a `VERIFIED` custody event and an `evidence.verified` audit event (success or failure), with a timestamp and coarse failure reason (`object_missing`, `object_tampered`, `decrypt_failed`, `digest_mismatch`, `original_not_preserved`). Failure reasons never include file content.
- **Analysis copies are separate.** Derived analysis copies are written to a `tenant-analysis://<tenant_id>/evidence/<evidence_id>/analysis/<copy_id>` namespace with the `evidence-analysis` purpose. Creating a copy reads and integrity-checks the original first and never modifies it.
- **Limits and duplicate handling.** Evidence uploads are bounded by `DHARMA_EVIDENCE_MAX_BYTES` (default 10 MiB) and checked again at the middleware request-size guard for the ingest path. Duplicate `(tenant_id, sha256_digest)` uploads return `409 evidence.duplicate`; on any ingest failure the stored ciphertext is deleted so no misleading record remains.
- **Case association.** `evidence_records.case_reference` is an optional tenant-scoped string until case management (DT-033) provides a case table. It is metadata only, not a foreign key yet.
- **API endpoints.** `POST /evidence`, `GET /evidence`, `GET /evidence/{id}` and `POST /evidence/{id}/verify`; see `docs/API.md`. Multipart upload requires the `python-multipart` package.
- **Known limitations.** The filesystem store is for development and tests, not production object storage. Local storage has no cross-process locking beyond exclusive create. Verification does not yet produce a signed verification receipt (deferred).

## DT-032 implementation notes

- **Hash chain.** `services/custody.py` owns `compute_custody_event_hash`, `append_custody_event`, `list_custody_events` and `verify_custody_chain`. The payload covers tenant, evidence, sequence, timestamp, event type, actor, details and previous hash in canonical JSON; the formula matches the audit chain style (`SHA-256(prev_hash + "\n" + canonical_json(payload))`). Details are round-tripped through canonical JSON before hashing so the stored and hashed values are identical.
- **Head tracking and locking.** `evidence_custody_heads` has one row per evidence record with `last_sequence`, `last_hash` and `updated_at`. Appends lock the `evidence_records` row and the head row on PostgreSQL. A unique constraint on `(tenant_id, evidence_id, sequence)` is the database backstop. On SQLite the row locks are no-ops and tests run single-process.
- **Append-only triggers.** Migration `d4e5f6a7b8c9` adds `dharma_trace_custody_immutable()` and two PostgreSQL triggers on `evidence_custody_events`: `evidence_custody_events_no_update_delete` and `evidence_custody_events_no_truncate`. SQLite receives equivalent `no_update` and `no_delete` triggers for development/test parity. Triggers raise an exception with `evidence_custody_events is append-only`.
- **Migration backfill.** Existing custody events are assigned sequences and hashes in `(occurred_at, id)` order per evidence record, and a head row is created for each evidence record that has events. New rows require non-null `sequence`, `prev_hash` and `event_hash`.
- **Read and verification API.** `GET /evidence/{id}/custody` lists events in sequence order (`evidence.read`). `GET /evidence/{id}/custody/verify` recomputes the chain and compares it with the head (`evidence.verify`). Verification is read-only and records no new custody event. Cross-tenant requests return `404`.
- **Residual risk.** Like the audit chain, custody hashes are unkeyed. A database administrator who can rewrite every event and the head (or disable triggers) can recompute a consistent chain. External signed checkpoints are still required before pilot; they are recorded as future work.

## Alternatives considered

- Storing evidence bytes directly in PostgreSQL: rejected, because it mixes
  tenant payloads into the control plane and complicates backups and RLS.
- A single shared bucket with tenant prefixes: rejected, because it relies on
  application checks alone; the interface keeps tenants physically separate.