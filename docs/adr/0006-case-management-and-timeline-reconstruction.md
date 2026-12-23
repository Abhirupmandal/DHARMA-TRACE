# ADR 0006 — Case management and timeline reconstruction (Phase 2, DT-033)

**Status:** Accepted (Phase 2 implementation, December 2026)

## Context

Evidence records already carry a free-text `case_reference` supplied at ingest. That
string is not validated, has no lifecycle and cannot group evidence reliably. Phase 2
needs tenant-scoped cases, an authoritative evidence-to-case link, and a rebuilt
timeline that joins case activity with the existing hash-chained custody events.
Case data must not weaken evidence isolation or modify originals.

## Decision

1. **Tenant-scoped `cases` table.** Each case has a unique `case_number` per tenant,
   a title, optional description and classification, a status (`open`, `under_review`,
   `closed`), a creator and timestamps. Closing a case records `closed_at`; reopening
   clears it. Cases never store evidence bytes or content.

2. **Authoritative links in `case_evidence_links`.** Link rows connect one case to
   one evidence record in the same tenant with a unique `(tenant_id, case_id,
   evidence_id)` constraint, a linking user, an optional note and a link time.
   Linking never changes the evidence row or its custody chain. `case_reference`
   on `evidence_records` stays as optional ingest metadata only.

3. **Case events in `case_events`.** The API appends `case_created`, `case_updated`,
   `status_changed`, `evidence_linked` and `evidence_unlinked` events with actor,
   optional evidence reference, timestamp and non-secret details. A status-only
   update emits `status_changed` only, not `case_updated`. These events are
   written in the same transaction as the change and as the matching audit event.

4. **Timeline is derived on read.** `services/cases.py:reconstruct_timeline` merges
   the case's `case_events` with `evidence_custody_events` for the currently linked
   evidence records, sorts by `occurred_at` UTC ascending, and returns source tags.
   Custody items keep `sequence`, `prev_hash` and `event_hash` so the chain stays
   inspectable and verifiable. No file bytes are returned.

5. **RBAC.** `case.read` is granted to every role. `case.manage` (create, update,
   link, unlink) is granted to owners, admins and analysts. Reviewers and auditors
   read cases and timelines only.

6. **RLS and audit.** Migration `e5f6a7b8c9d0` enables and forces the existing
   `tenant_isolation` RLS policy on all three case tables. Every mutation writes a
   tenant audit event (`case.created`, `case.updated`, `case.status_changed`,
   `case.evidence_linked`, `case.evidence_unlinked`). Cross-tenant case identifiers
   return `404 case.not_found`; cross-tenant evidence links return
   `404 evidence.not_found`.

## Consequences

- A case timeline is always consistent with the live case state and the custody
  chains; it cannot drift from stored copies.
- Unlinking an evidence record removes its custody events from future timelines,
  while the `evidence_unlinked` case event keeps the history of the link.
- The timeline is not itself a hash chain and `case_events` has no append-only
  database trigger. Integrity relies on tenant isolation, audit events and the
  underlying custody chains. Adding append-only triggers or signing checkpoints for
  case events is deferred.
- No case deletion, evidence unlinking audit retention job or UI screen is included
  in this change.

## Alternatives considered

- Reusing `evidence_records.case_reference` as the foreign key: rejected because
  free-text ingest metadata cannot enforce tenancy, uniqueness or lifecycle.
- Storing a materialised timeline table: rejected for now because a read-time merge
  is small, always current, and avoids a second copy of custody data.
- Storing evidence content or decoded text in case events: rejected to keep evidence
  bytes out of the control plane and out of timeline responses.
