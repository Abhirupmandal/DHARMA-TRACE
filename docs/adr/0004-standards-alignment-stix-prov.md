# ADR 0004: Standards Alignment (STIX, PROV, JSON Schema)

Status: Accepted (Phase 1).

## Context

The long-term goal is interoperable cybercrime intelligence. A custom schema would make future exchange expensive and would not interoperate with existing tools.

## Decision

Draft 0.1.0 schemas in `standards/schemas` use:

- STIX 2.1 for intelligence objects.
- W3C PROV-JSON for provenance.
- JSON Schema for validation.
- TAXII 2.1 as the planned Phase 7 transport.

Each intelligence object records kind (`observed`, `inferred`, `hypothesis`, `assessment`), verification state, confidence with limitations, handling metadata and mandatory assertion limits. Relationships require at least one alternative hypothesis and a human-review state. The schema constant `supports_identity_attribution` is false in 0.1.0.

## Consequences

- Schemas are easier to exchange with external tools later.
- Confidence and provenance are part of the data model, not an afterthought.
- The schemas are drafts, not a complete STIX/TAXII implementation.
- Breaking schema changes require a version decision and migration notes.
