# ADR 0001: Modular Monolith and Phase Gates

Status: Accepted (Phase 1).

## Context

DHARMA TRACE has many planned modules: identity, evidence, intelligence, financial, campaigns, AI, exchange and workspace. Implementing all of them at once would create an untested system with unclear boundaries and security risk.

## Decision

Phase 1 is a modular monolith for the control plane. The API is one deployable application with internal modules: `security`, `services`, `api`, `models`, `schemas`. Planned modules are not implemented until their phase gate opens. Phase gates require working code, tests, documentation and security review for the previous phase.

## Consequences

- Early development is fast and easy to run locally.
- Tenant isolation and audit can be designed once and reused.
- The monolith can later split by module if an operational reason appears.
- We must avoid turning the control plane into a shared query surface for tenant data. Phase 2+ data stays in separate stores and access paths.
- We cannot claim Phase 2+ functionality exists in Phase 1.
