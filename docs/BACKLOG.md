# DHARMA TRACE — GitLab Issue Backlog (Phase 1 and next)

Issues cannot be created until the canonical GitLab remote exists. This file is the source list for them.

## Phase 0 / documentation

- DT-001 Complete repository audit and document architecture.
- DT-002 Write API contract and database schema docs.
- DT-003 Write threat model and data governance.
- DT-004 Write deployment, disaster recovery, testing and roadmap docs.
- DT-005 Create ADRs for monolith, tenant isolation, auth and standards.

## Phase 1 — identity, security, tenant isolation

- DT-010 Implement tenant provisioning and wrapped DEKs.
- DT-011 Implement Argon2id authentication with lockout.
- DT-012 Implement cookie sessions, JWT access tokens and refresh rotation.
- DT-013 Implement TOTP MFA and recovery codes.
- DT-014 Implement RBAC and permission checks.
- DT-015 Implement single-use invitations.
- DT-016 Implement per-tenant hash-chained audit log and verification.
- DT-017 Implement key rotation.
- DT-018 Implement Redis-backed rate limiting.
- DT-019 Implement PostgreSQL RLS and append-only audit triggers.
- DT-020 Implement Next.js workspace screens.
- DT-021 Add automated tests for auth, RBAC, isolation, MFA, audit and keys.
- DT-022 Add CI pipeline with lint, tests, migration round-trip and frontend build.

## Phase 2 — evidence

- DT-030 Design evidence ingestion and storage interfaces.
- DT-031 Implement SHA-256 integrity verification and original preservation.
- DT-032 Implement chain-of-custody events.
- DT-033 Implement case management and timeline reconstruction.
- DT-034 Add evidence tests and provenance validation.

## Phase 3 — intelligence

- DT-040 Implement URL/domain enrichment interfaces.
- DT-041 Implement threat indicator management.
- DT-042 Implement cross-case indicator correlation.

## Phase 4 — financial

- DT-050 Design authorised transaction import workflow.
- DT-051 Implement transaction normalisation and temporal graphs.
- DT-052 Implement pattern detection with observed/inferred separation.

## Phase 5 — campaign intelligence

- DT-060 Implement entity resolution and graph clustering.
- DT-061 Implement template similarity and alternative hypotheses.
- DT-062 Implement human review workflow.

## Phase 6 — AI research

- DT-070 Create model registry and experiment framework.
- DT-071 Implement evaluation, calibration and explainability.
- DT-072 Add prompt-injection and bias tests.

## Phase 7 — exchange

- DT-080 Implement TAXII 2.1 collections and policy gateway.
- DT-081 Implement signed audit checkpoints.

## Security and operations

- DT-090 Run PostgreSQL RLS and trigger integration tests.
- DT-091 Run external penetration test.
- DT-092 Implement OIDC federation.
- DT-093 Implement KMS/HSM key wrapping.
- DT-094 Implement email delivery for invitations.
