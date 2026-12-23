# DHARMA TRACE — Roadmap

## Phase 0 — Repository audit and architecture

- Completed: directory layout, README, SECURITY, CONTRIBUTING, ADRs, API, DB, threat model, governance.

## Phase 1 — Identity, security and tenant isolation (current)

- Completed code: FastAPI control plane with registration, login, MFA, session refresh, RBAC, tenant keys, audit chain, invitations, RBAC matrix, schema, docs, tests, migration, Docker compose, ruff and pytest.
- PostgreSQL check: opt-in integration tests run migrations, RLS isolation and append-only audit triggers on PostgreSQL 16 with a non-superuser runtime role. Remaining checks: run that CI job and staging validation; integration tests with real Redis; email delivery; production configuration; penetration test.

## Phase 2 — Evidence intelligence core

- Evidence ingestion, SHA-256 integrity verification, original preservation, metadata extraction, provenance, chain-of-custody events, case management, timeline reconstruction, evidence-referenced report generation.

## Phase 3 — Digital infrastructure intelligence

- URL and domain analysis, DNS and certificate metadata enrichment, public observable infrastructure intelligence, threat indicator management, phishing campaign pattern analysis, malware metadata and static analysis integrations, cross-case indicator correlation.

## Phase 4 — Financial intelligence

- Import authorised transaction records, normalise data, build temporal transaction graphs, identify recurring beneficiary identifiers, detect unusual patterns, analyse transaction relationships, preserve source references, separate observed facts from algorithmic hypotheses.

## Phase 5 — Cross-case campaign intelligence

- Cross-case correlation, entity resolution, temporal graph analysis, shared infrastructure discovery, message‑template similarity, fraud campaign clustering, explainable relationship detection, alternative hypothesis generation, human analyst review.

## Phase 6 — AI research and explainability

- Graph anomaly detection, machine learning, NLP‑based evidence extraction, multimodal evidence processing, clustering, graph neural network experimentation, model evaluation, confidence calibration, explainability, versioned models and reproducible experiments.

## Phase 7 — Controlled intelligence exchange

- Policy-controlled cross‑tenant data sharing, TAXII 2.1 collections, STIX 2.1 object exchange, signed audit checkpoints, jurisdiction checks, revocation and exchange audit.

## Phase 8 — Institutional workspace

- Role‑based UI workspace, investigation workspace, evidence browsing, intelligence graph, case management, analyst review queue, reporting.

## Phase 9 — Independent security and performance validation

- External penetration test, threat‑model review, performance benchmarks, backup‑restore drill, audit‑checkpoint validation.

## Phase 10 — Controlled institutional pilot preparation

- Deploy to a single institution under legal review, run DPIA, sign off on data handling, open governance, then consider broader rollout.

Dependencies: each phase requires a working code base, automated tests, documentation and a security review before the next phase can start.
