# DHARMA TRACE — System Architecture

Status: Phase 1 reference architecture, December 2026. This document separates what is implemented from what is planned. See [docs/ROADMAP.md](docs/ROADMAP.md) for phase gates.

## 1. Goals and non-goals

**Goals**

- Give each institution a strictly isolated workspace for evidence and intelligence work.
- Preserve provenance, integrity and accountability for every record and every access decision.
- Produce explainable, reproducible findings that keep observed facts separate from algorithmic hypotheses.
- Use open, vendor-neutral standards (STIX 2.1, TAXII 2.1, W3C PROV, JSON Schema) so intelligence can be exchanged under explicit policy.
- Remain useful to investigators and reviewers without claiming any law-enforcement authority.

**Non-goals for Phase 1**

- No evidence ingestion or case files.
- No infrastructure enrichment, financial analysis, campaign graphs, AI models or exchange endpoints.
- No bank access, communications interception, endpoint access, physical tracking or automated reporting.
- No claim of production certification, pilot deployment or institutional partnership.

## 2. Product modules and phase status

| Module | Purpose | Phase | Status in this repository |
| --- | --- | --- | --- |
| **A. Evidence** | Ingestion, SHA-256 integrity, original preservation, metadata, provenance, chain of custody, cases, timelines, relationship maps, referenced reports | 2 | Designed in architecture and schemas; not implemented |
| **B. Intelligence** | URL/domain analysis, DNS and certificate metadata, public infrastructure intelligence, indicators, phishing patterns, malware metadata, cross-case correlation, confidence and verification states | 3 | Designed; not implemented |
| **C. Financial** | Authorised transaction import, normalisation, temporal graphs, recurring beneficiaries, anomaly detection, source references, fact/hypothesis separation | 4 | Designed; not implemented |
| **D. Campaign Intelligence** | Cross-case correlation, entity resolution, temporal graphs, shared infrastructure, template similarity, clustering, explanations, alternatives, human review | 5 | Designed; not implemented |
| **E. AI Research** | Graph anomalies, ML, NLP extraction, multimodal processing, clustering, GNN experiments, evaluation, calibration, explainability, model versioning | 6 | Methodology only; no models trained |
| **F. Command** | Executive overview, investigation workspace, cases, graph visualisation, timelines, review queue, audit monitoring, reporting, RBAC | 1 and 8 | Phase 1 foundation workspace implemented; investigation features planned |
| **G. Standards** | STIX/TAXII/PROV profiles, evidence/intelligence/relationship schemas, confidence semantics, provenance, handling metadata, API specs, interoperability tests, documentation | 0–1 and 7 | Draft 0.1.0 schemas, examples, tests and docs implemented; exchange profile planned |

## 3. Directory architecture

```text
DHARMA-TRACE/
├── apps/
│   ├── api/
│   │   ├── alembic/
│   │   │   ├── env.py
│   │   │   └── versions/810ee25ed36a_phase_1_control_plane.py
│   │   ├── dharma_trace/
│   │   │   ├── asgi.py                 ASGI entry point
│   │   │   ├── main.py                 app factory, middleware, error handlers
│   │   │   ├── config.py               environment settings and fail-closed validation
│   │   │   ├── db.py                   engine, UTC type, tenant context binding
│   │   │   ├── models.py               SQLAlchemy control-plane models
│   │   │   ├── schemas.py              Pydantic request/response contracts
│   │   │   ├── errors.py               typed application errors
│   │   │   ├── security/
│   │   │   │   ├── passwords.py        Argon2id hashing and password policy
│   │   │   │   ├── tokens.py           JWT access/MFA tokens, scoped opaque tokens
│   │   │   │   ├── crypto.py           tenant DEK wrapping and secret box
│   │   │   │   └── rbac.py             roles and permission matrix
│   │   │   ├── services/
│   │   │   │   ├── audit.py            hash-chained append and verification
│   │   │   │   ├── tenants.py          provisioning, keys, overview
│   │   │   │   ├── auth.py             sign-in, MFA, sessions, refresh rotation
│   │   │   │   └── members.py          invitations, membership changes, audit queries
│   │   │   └── api/
│   │   │       ├── deps.py             DB, auth, permission, cookie, rate-limit deps
│   │   │       ├── middleware.py       request IDs, headers, CSRF and Origin guard
│   │   │       ├── rate_limit.py       in-memory and Redis limiters
│   │   │       └── routers/            health, auth, tenants, members, audit
│   │   ├── tests/                      pytest suite
│   │   ├── pyproject.toml
│   │   └── alembic.ini
│   └── web/
│       ├── src/app/                    landing, login, register, invite, workspace pages
│       ├── src/components/             AppShell, AuthShell, SessionProvider, UI primitives
│       ├── src/lib/                    API client, typed contracts, formatting
│       └── package.json
├── standards/
│   ├── schemas/                        draft JSON Schemas 0.1.0
│   ├── examples/                       synthetic examples
│   └── README.md
├── infra/docker/                       API and web Dockerfiles
├── scripts/generate_dev_env.py
├── docs/                               API, DB, threat model, governance, roadmap, ADRs
├── compose.yaml
├── .gitlab-ci.yml
└── .env.example
```

## 4. Logical architecture

```text
                    ┌───────────────────────────────────────────┐
                    │  Institutional workspace (Next.js)        │
                    │  Overview · Members · Audit · Security    │
                    └──────────────────────┬────────────────────┘
                                           │ HTTPS + cookies / bearer
                                           ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│                        CONTROL PLANE (Phase 1, implemented)                   │
│  FastAPI API                                                                  │
│   • request ID, security headers, Origin check, body limit, CSRF guard       │
│   • authentication: JWT access + session check                               │
│   • RBAC permission dependency + tenant-scoped transactions                  │
│   • services: tenants, auth, members, audit                                  │
│   • rate limiting (Redis when configured)                                    │
└───────────────┬───────────────────────────────┬──────────────────────────────┘
                │                               │
                ▼                               ▼
     ┌──────────────────────┐          ┌──────────────────┐
     │ PostgreSQL           │          │ Redis            │
     │ control-plane data   │          │ rate-limit state │
     │ + RLS policies       │          │ (ephemeral)      │
     └──────────────────────┘          └──────────────────┘

┌──────────────────────────────────────────────────────────────────────────────┐
│                INSTITUTIONAL DATA ENVIRONMENTS (Phase 2+, planned)           │
│  Per-tenant evidence storage (object store, tenant KMS key)                  │
│  Case/evidence metadata store · Neo4j graph · OpenSearch index               │
│  Durable workers (Celery or equivalent) for parsing, enrichment, models      │
│  Separate financial-data environment with stricter policy and access records │
└──────────────────────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────────────────────┐
│              STANDARDS AND EXCHANGE PLANE (Phase 7, planned)                  │
│  STIX 2.1 objects · TAXII 2.1 collections · W3C PROV provenance              │
│  Policy-controlled exchange gateway · signed audit checkpoints               │
└──────────────────────────────────────────────────────────────────────────────┘
```

### Control plane vs. data plane

Phase 1 implements the **control plane**: who an actor is, which workspace they belong to, what role they hold, how workspace keys are wrapped, and what they did. It deliberately stores no evidence, case content, indicators, financial records or AI features.

Phase 2+ adds a **data plane** where tenant data lives in separate stores with tenant-specific keys. The control plane must not become a shared query surface for tenant data. Cross-tenant work is allowed only through the Phase 7 exchange workflow with explicit policy, not by joining tenant databases.

## 5. Phase 1 request flow

1. A browser sends a request to the Next.js app. The app calls the API with `credentials: include`; unsafe methods include the CSRF double-submit header.
2. FastAPI middleware attaches a request ID, rejects disallowed Origins, enforces the JSON body limit and, for cookie-authenticated unsafe requests, checks CSRF.
3. The authentication dependency extracts a bearer token or access cookie and verifies the JWT signature, issuer, audience, type and expiry.
4. The token's tenant ID is used to set the transaction-local PostgreSQL setting `app.tenant_id`. The session row is loaded, then the user, tenant and membership are checked for active status. Role comes from the current membership row, not the token claim.
5. The route's permission dependency checks the current role. A denial is appended to the tenant audit chain, committed, and returned as `403`.
6. The service runs its work inside the tenant-scoped transaction. PostgreSQL RLS policies on tenant-scoped tables compare `tenant_id` with `app.tenant_id` as a second layer.
7. Mutations and their audit events commit together. Reads do not expose data outside the tenant scope.

## 6. Tenant, identity and authorisation model

- **Tenant** — an institution workspace. Holds slug, name, primary jurisdiction, status and a wrapped DEK.
- **User** — a global identity keyed by normalised email. A user can belong to multiple tenants.
- **Membership** — the link between a user and a tenant, with one role and a status. Unique on `(tenant_id, user_id)`.
- **Role** — owner, admin, analyst, reviewer or auditor. Permissions are defined in `security/rbac.py`.
- **Session** — one sign-in for one user in one tenant. Holds authentication methods, expiry, revocation and request metadata. Access tokens reference the session; each request re-checks it.
- **Invitation** — a one-time, time-limited token bound to an email and a tenant. The raw token is returned once; only its SHA-256 hash is stored.
- **Tenant key** — a random 32-byte DEK wrapped by AES-256-GCM under the environment master key. Associated data binds the ciphertext to tenant ID and key version.

### Authorization matrix (Phase 1)

| Permission | Owner | Admin | Analyst | Reviewer | Auditor |
| --- | --- | --- | --- | --- | --- |
| `tenant.read` | yes | yes | yes | yes | yes |
| `tenant.update` | yes | no | no | no | no |
| `tenant.key.rotate` | yes | no | no | no | no |
| `member.read` | yes | yes | yes | yes | yes |
| `member.invite` | yes | yes | no | no | no |
| `member.update` | yes | yes | no | no | no |
| `audit.read` | yes | yes | no | no | yes |
| `audit.verify` | yes | yes | no | no | yes |

Membership constraints:

- The owner membership cannot be changed in Phase 1; invitation and update endpoints cannot assign the owner role.
- Actors cannot change their own role or status through the member update endpoint.
- Admins cannot modify owners.
- Suspending a membership revokes all sessions for that user in that tenant immediately.
- An active token's role claim is ignored for authorization; the current membership role is used.

## 7. Data architecture

Phase 1 uses PostgreSQL as the system of record. SQLite is supported only for local tests and development convenience.

- **Control-plane tables**: tenants, users, memberships, invitations, auth_sessions, refresh_tokens, recovery_codes, tenant_keys, audit_heads, audit_events. Full details are in [docs/DATABASE.md](docs/DATABASE.md).
- **Tenant scope**: every tenant-owned table carries a non-null `tenant_id`. Application queries include it, and PostgreSQL RLS policies enforce it when the runtime role is not a superuser/owner bypass. See the deployment caveat in [SECURITY.md](SECURITY.md).
- **Audit**: per-tenant sequence plus SHA-256 chain. Appends lock the tenant's audit head row. The migration adds triggers that reject UPDATE, DELETE and TRUNCATE on `audit_events` in PostgreSQL.
- **Future stores** (not in Phase 1): dedicated per-tenant evidence storage with tenant-specific keys; PostgreSQL for case metadata; Neo4j for relationship graphs; OpenSearch for searchable evidence and indicators; Redis for queues/caches; Celery or an equivalent durable engine for processing. Neo4j, OpenSearch and Celery are intentionally not in `compose.yaml` yet because nothing in Phase 1 uses them.

## 8. Cryptographic design (Phase 1)

| Purpose | Primitive | Notes |
| --- | --- | --- |
| Password storage | Argon2id, 64 MiB, 3 iterations, parallelism 2, 32-byte hash | Rehash supported on successful sign-in |
| Access tokens | JWT HS256, 15 minutes | Issuer, audience, type, session and tenant claims; strict algorithm allowlist |
| Refresh tokens | 48 random bytes plus non-secret tenant prefix; SHA-256 hash stored | Rotated on every use; replay revokes the session |
| Invitation tokens | Same scoped opaque format | Single use, 72-hour default expiry |
| Tenant key wrapping | AES-256-GCM under a 32-byte master key | AAD = `dharma-trace:tenant-dek:v1:{tenant_id}:{version}` |
| MFA seed encryption | AES-256-GCM under a separate 32-byte key | AAD = `dharma-trace:mfa-seed:{user_id}` |
| TOTP | RFC 6238 via pyotp, 30-second step, window ±1 with replay tracking | Recovery codes are single-use SHA-256 hashes |

The master key and MFA key are environment secrets in Phase 1. The `EnvelopeKeyManager` interface is the seam for replacing the environment master key with a cloud KMS or HSM. A `KeyCustodyProvider` abstraction now sits behind `EnvelopeKeyManager`: `EnvironmentKeyCustodyProvider` uses the environment master key, and `KmsKeyCustodyProvider` is a stub ready for a KMS client (AWS KMS, GCP Cloud KMS, Azure Key Vault, or an on-prem HSM). Select the backend with `DHARMA_KEY_CUSTODY_BACKEND`.

## 9. Standards alignment

Draft 0.1.0 JSON Schemas live in `standards/schemas`:

- **Evidence package**: STIX 2.1 bundle for the evidence object and context, W3C PROV-JSON for provenance, SHA-256 integrity block and handling metadata.
- **Intelligence object**: STIX 2.1 object in a vendor-neutral envelope with kind (`observed`, `inferred`, `hypothesis`, `assessment`), confidence, verification state, handling and mandatory assertion limits.
- **Relationship assertion**: bounded relationship with provenance, analytic method, at least one alternative hypothesis, mandatory human review state and `supports_identity_attribution: false` as a constant.
- **Confidence semantics**: [0,1] score with band, method, mandatory limitations and calibration version requirement for calibrated models.
- **Data handling**: classification, allowed jurisdictions, purpose, lawful basis, retention, sharing mode, personal/financial flags, allowed roles and restrictions.

TAXII 2.1 is the planned transport for Phase 7. These schemas are not a complete STIX/TAXII implementation and do not replace the official OASIS conformance tests.

## 10. Deployment topology

- **Local development**: `compose.yaml` with PostgreSQL 16, Redis 7, the API container (runs migrations then Uvicorn) and the web container. All published ports bind to `127.0.0.1`.
- **CI**: GitLab CI runs Ruff and pytest, an Alembic round-trip on SQLite, frontend typecheck and production build, and dependency audits. The pipeline file exists; it has not been executed on GitLab from this clone.
- **Production**: not deployed and not yet defined in Terraform or Kubernetes. Production requires TLS termination, a non-privileged database role, external secret management, a KMS/HSM for key wrapping, managed Redis or equivalent, backups, monitoring and an external anchor for audit checkpoints. Kubernetes and Terraform should be added only when an operational pilot justifies them.

## 11. Architectural decisions

- [ADR 0001](docs/adr/0001-modular-monolith-and-phase-gates.md): modular monolith and phase gates for Phase 1.
- [ADR 0002](docs/adr/0002-tenant-isolation-and-key-wrapping.md): application tenant scoping + PostgreSQL RLS + wrapped per-tenant DEKs.
- [ADR 0003](docs/adr/0003-local-auth-cookies-and-csrf.md): local auth with cookie sessions, CSRF and bearer support; OIDC federation deferred.
- [ADR 0004](docs/adr/0004-standards-alignment-stix-prov.md): STIX 2.1, PROV and JSON Schema profiles.
- [ADR 0005](docs/adr/0005-evidence-ingestion-and-storage.md): evidence ingestion, encrypted object storage, integrity and custody hash chain.
- [ADR 0006](docs/adr/0006-case-management-and-timeline-reconstruction.md): tenant-scoped cases, evidence links and derived case timeline reconstruction.

## 12. Known architectural limits

- The control plane and tenant tables currently share one PostgreSQL database/schema in Phase 1. Logical isolation is enforced with tenant IDs, transaction context and RLS. Physical separation for evidence storage arrives with Phase 2.
- Audit hash chain verification detects local inconsistency. It cannot stop a database administrator from rewriting the whole chain; signed external checkpoints are required later (Phase 9 hardening).
- Local auth is the only implemented identity provider. OIDC federation is an interface-level design requirement, not an implemented feature.
- There is no e-mail delivery service. Invitation links are returned once to the inviter for manual delivery over a trusted channel.
- No model code exists yet, so there is no model evaluation result to report.
