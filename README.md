# DHARMA TRACE

**Investigation-support infrastructure for legitimate institutions working against cyber-enabled financial crime.**

DHARMA TRACE is an independent, India-headquartered technology initiative. It is not a government agency and not a law-enforcement authority. The platform is being built in controlled phases so that provenance, access boundaries and human review are designed in before any evidence or intelligence is processed.

This repository currently contains **Phase 1: identity, security and tenant isolation**, plus the architecture, standards drafts and Phase 2+ backlog. It does not yet ingest evidence, enrich infrastructure, analyse financial records, run AI models or exchange intelligence.

## Current status

| Area | Status in this repository |
| --- | --- |
| Phase 0: repository audit and architecture | Complete as documents and ADRs |
| Phase 1: identity, security, tenant isolation | Implemented in code, with automated tests and a working Next.js workspace |
| Phase 2+: Evidence, Intelligence, Financial, Campaigns, AI Research, Exchange | Designed on paper only; not implemented |
| Docker Compose stack | Defined; not started in the build environment used for this branch because no Docker daemon was available |
| PostgreSQL RLS and audit triggers | Defined in the Alembic migration and tested on real PostgreSQL 16 by opt-in integration tests (non-superuser runtime role); SQLite migration round-trip also passes |
| GitLab issues / merge requests | Not created because the current clone has a GitHub remote and no GitLab remote is configured |

See [docs/PHASE-1-PLAN.md](docs/PHASE-1-PLAN.md) for the exact scope, checks and remaining risks.

## What works in Phase 1

- Institution-level workspaces with server-side tenant scoping on every query and an additional PostgreSQL RLS policy layer.
- Local sign-in with Argon2id password hashing, account lockout, short-lived access tokens, rotating refresh tokens with reuse detection, and optional OAuth2-style bearer use for API clients.
- TOTP multi-factor authentication, single-use recovery codes and TOTP replay protection.
- Cookie sessions with `HttpOnly`, `SameSite=Lax`, double-submit CSRF checks and an Origin allowlist.
- Server-enforced RBAC with five roles: owner, admin, analyst, reviewer and auditor. Every denied action is audited.
- Single-use, expiring invitations. Existing accounts must confirm their password to join another workspace.
- Per-workspace AES-256-GCM data-encryption keys, wrapped with a master key and bound to tenant and key version by AEAD associated data. Owner-only key rotation keeps retired versions for decryption.
- Per-workspace SHA-256 hash-chained audit log with an on-demand verification endpoint. PostgreSQL adds an append-only trigger to the audit table.
- A Next.js workspace for overview, members, audit verification and account security, with loading, empty, error and permission-limited states.
- JSON Schemas and synthetic examples for evidence packages, intelligence objects, relationships, confidence and data handling, anchored to STIX 2.1, TAXII 2.1 (transport, Phase 7) and W3C PROV.

## Repository layout

```text
.
├── apps/
│   ├── api/                     FastAPI control-plane service
│   │   ├── dharma_trace/        application package
│   │   ├── alembic/             database migrations (including PostgreSQL RLS)
│   │   └── tests/               pytest suite, including standards validation
│   └── web/                     Next.js 15 + React 19 + Tailwind workspace
├── standards/
│   ├── schemas/                 draft 0.1.0 JSON Schemas
│   └── examples/                synthetic examples
├── infra/docker/                API and web Dockerfiles
├── scripts/                     development helpers
├── docs/                        architecture, security, API, governance, roadmap, ADRs
├── compose.yaml                 local PostgreSQL + Redis + API + web
├── .gitlab-ci.yml               CI pipeline definition
└── .env.example                 environment template
```

## Quick start

Prerequisites for the container path: Docker with the Compose plugin. The local manual path needs Python 3.11+, Node.js 20+ and npm.

### 1. Generate local secrets

```bash
python scripts/generate_dev_env.py
```

This writes a git-ignored `.env` with random keys. Never commit it. To rotate or replace it, add `--force`.

### 2. Start the stack with Docker Compose

```bash
docker compose up --build
```

- Workspace: <http://localhost:3000>
- API docs (OpenAPI): <http://localhost:8000/api/docs>
- API health: <http://localhost:8000/health/ready>

Then open the workspace, choose **Create workspace**, and create the first owner account. The API runs migrations before it starts.

### 3. Or run the services directly

The API:

```bash
cd apps/api
python -m venv .venv
# Linux/macOS: source .venv/bin/activate    Windows: .venv\Scripts\activate
pip install -e ".[dev]"
export DHARMA_DATABASE_URL="sqlite+pysqlite:///./dharma-dev.db"
export DHARMA_JWT_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export DHARMA_MASTER_KEY="$(python -c 'import base64, os; print(base64.b64encode(os.urandom(32)).decode())')"
export DHARMA_MFA_KEY="$(python -c 'import base64, os; print(base64.b64encode(os.urandom(32)).decode())')"
python -m alembic upgrade head
uvicorn dharma_trace.asgi:app --host 127.0.0.1 --port 8000
```

The web workspace, in another terminal:

```bash
cd apps/web
npm ci
NEXT_PUBLIC_API_URL=http://localhost:8000 npm run dev
```

Use `http://localhost:3000` and `http://localhost:8000` consistently. Cookies are host-scoped and CORS expects the web origin `http://localhost:3000`.

### 4. Run checks

```bash
# Backend lint and tests
cd apps/api && python -m ruff check dharma_trace tests && python -m pytest -q

# Frontend typecheck and production build
cd apps/web && npm run typecheck && npm run build

# Migration round-trip on SQLite (set the same DHARMA_* variables as above)
cd apps/api && python -m alembic upgrade head && python -m alembic downgrade base && python -m alembic upgrade head
```

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — directory architecture, system design, module boundaries and data flows.
- [SECURITY.md](SECURITY.md) — implemented security controls, limitations and reporting.
- [CONTRIBUTING.md](CONTRIBUTING.md) — GitLab workflow, coding standards and ethical rules.
- [docs/API.md](docs/API.md) — Phase 1 API contract and permissions.
- [docs/DATABASE.md](docs/DATABASE.md) — schema, integrity rules, RLS and migrations.
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) — assets, trust boundaries, threats and residual risk.
- [docs/DATA-GOVERNANCE.md](docs/DATA-GOVERNANCE.md) — handling rules, jurisdiction, financial data and AI boundaries.
- [docs/TESTING.md](docs/TESTING.md) — test strategy, executed checks and gaps.
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — local and production deployment guidance.
- [docs/DISASTER-RECOVERY.md](docs/DISASTER-RECOVERY.md) — backup, restore and key-loss runbooks.
- [docs/ROADMAP.md](docs/ROADMAP.md) — Phase 0–10 roadmap with dependencies.
- [docs/BACKLOG.md](docs/BACKLOG.md) — GitLab issue backlog.
- [docs/PHASE-1-PLAN.md](docs/PHASE-1-PLAN.md) — Phase 1 implementation plan and result.
- [docs/RESEARCH-METHODOLOGY.md](docs/RESEARCH-METHODOLOGY.md) and [docs/MODEL-EVALUATION.md](docs/MODEL-EVALUATION.md) — research and evaluation standards (no models trained yet).
- [standards/README.md](standards/README.md) — interoperability schemas and confidence semantics.
- [docs/adr/](docs/adr/) — Architecture Decision Records.

## Ethical and legal boundaries

DHARMA TRACE is investigation-support technology. It must not be used to:

- access bank, telecom or other systems without authorisation;
- intercept communications, track people physically or expose private personal information;
- label a person as criminal from an isolated indicator or from AI output;
- automate accusations or reports without human review.

Development uses synthetic data and lawfully available public intelligence. Every future finding must preserve provenance, distinguish observed from inferred relationships, show confidence limitations and support human review. Financial features may only use lawfully obtained, authorised records.

## License

Apache License 2.0. See [LICENSE](LICENSE).
