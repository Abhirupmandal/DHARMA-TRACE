# DHARMA TRACE Standards

Status: Draft 0.1.0. No exchange implementation exists yet. These schemas define the interoperability target for later phases.

## Contents

- `schemas/evidence-package.schema.json` — evidence object in a STIX 2.1 bundle, SHA-256 integrity and W3C PROV provenance.
- `schemas/intelligence-object.schema.json` — vendor-neutral intelligence object with kind, confidence, verification, handling and assertion limits.
- `schemas/relationship.schema.json` — bounded relationship with provenance, alternative hypotheses and human-review state.
- `schemas/confidence-semantics.schema.json` — confidence score, band, method, limitations and calibration version rule.
- `schemas/data-handling.schema.json` — classification, jurisdiction, purpose, lawful basis, retention, sharing, personal/financial flags, roles and restrictions.
- `examples/` — synthetic examples that pass `apps/api/tests/test_standards.py`.

## Rules

- `supports_identity_attribution` is false in 0.1.0.
- Inferred and hypothesis objects require a human review state.
- Every relationship requires at least one alternative hypothesis.
- Confidence always includes at least one limitation.
- `financial_restricted` data cannot use `policy_controlled` sharing in 0.1.0.
- Breaking changes require a schema version decision and migration notes.

See `docs/API.md` for the Phase 1 API contract and `docs/DATABASE.md` for the Phase 1 schema.
