# DHARMA TRACE — Testing Strategy

## Goals

Tests must prove the security properties of Phase 1, not just happy paths. Later phases must add tests for evidence integrity, provenance, isolation, graph correctness and model behaviour.

## Executed checks (Phase 1)

Commands run in the build environment:

```bash
cd apps/api
./.venv/Scripts/python.exe -m ruff check dharma_trace tests
./.venv/Scripts/python.exe -m pytest -q

cd apps/web
npm run typecheck
npm run build

cd apps/api
./.venv/Scripts/python.exe -m alembic upgrade head
./.venv/Scripts/python.exe -m alembic downgrade base
./.venv/Scripts/python.exe -m alembic upgrade head
```

Result at the last full run: unit tests passed and `2` PostgreSQL integration tests passed against PostgreSQL 16 (the integration tests are skipped when `DHARMA_TEST_POSTGRES_ADMIN_URL` is not set); Alembic upgrade/downgrade/upgrade round-trip passed on SQLite. Frontend typecheck and build were verified in the Phase 1 run. Check the pytest summary line for the current unit test count.

## Test coverage

- `test_health.py`: liveness, readiness and request ID.
- `test_auth.py`: registration, login, lockout, cookies, CSRF, Origin, refresh rotation/reuse, session revocation, MFA activation and replay.
- `test_rbac_tenant_isolation.py`: role denials, cross-tenant member access and audit access.
- `test_mfa.py`: enrolment, activation, recovery codes, replay and disable.
- `test_audit_keys.py`: audit chain verification and tamper detection; key wrapping, AAD binding and rotation.
- `test_policy_limits.py`: password policy, rate limiting, headers and body limit.
- `test_standards.py`: schema and example validation, confidence and identity-attribution rules.
- `test_evidence.py`, `test_evidence_integrity.py`, `test_evidence_models_rbac.py`: evidence ingest, SHA-256 verification, original preservation, tamper detection, analysis copy separation, RBAC, tenant isolation, provenance and duplicate handling.
- `test_custody_chain.py`: custody event hash chaining, tamper and deleted-tail detection, custody read/verify API with RBAC and tenant isolation, and migration append-only triggers plus downgrade.
- `test_cases.py`: case create/read/update/status with audit and timeline events, evidence link and unlink, duplicate and missing links, timeline reconstruction order and content, RBAC (`case.read` vs `case.manage`), cross-tenant isolation and migration tables plus downgrade.
- `test_exports.py`: controlled export with password + fresh MFA confirmation, `exported` custody and audit events, ZIP package contents, RBAC and tenant isolation, and the standalone offline verifier `tools/verify_export.py` (valid package, tampered original, tampered manifest, rewritten chain, signature check with the key).
- `test_checkpoint_job.py`: checkpoint job cycle (create, verify, slug filter, error output), `integrity_alerts` migration and downgrade, owners/auditors recipient targeting, alert dedupe and automatic resolve, alert API RBAC, email and webhook delivery with failure handling, and the `python -m dharma_trace.cli checkpoints run --once` command.
- `test_case_integrity.py`: one-click case integrity check with a dated report, report hash recomputation, per-evidence digest and custody results, tampered original and broken chain detection, empty case, RBAC and cross-tenant isolation.
- `test_postgres_integration.py`: real PostgreSQL tests. They create a temporary database and a non-superuser, `NOBYPASSRLS` runtime role, run Alembic migrations, check RLS on every tenant-scoped table (including cases, case evidence links and case events), check read isolation, cross-tenant write rejection, zero rows without context, no transaction-local leak, and check that `UPDATE`, `DELETE` and `TRUNCATE` on `audit_events` and `evidence_custody_events` are rejected by the database triggers.

## PostgreSQL integration tests

The PostgreSQL tests are skipped unless `DHARMA_TEST_POSTGRES_ADMIN_URL` is set. The URL must use a role that can create a temporary database and role, such as the local Compose superuser. The tests drop the temporary database and role when they finish.

```bash
cd apps/api
# Example with the local Compose PostgreSQL superuser
DHARMA_TEST_POSTGRES_ADMIN_URL="postgresql+psycopg://dharma:<password>@127.0.0.1:5432/dharma_trace" \
  ./.venv/Scripts/python.exe -m pytest tests/test_postgres_integration.py -q
```

In GitLab CI, the `backend-postgres-integration` job runs these tests against a `postgres:16-alpine` service. The runtime test role is separate from the migration owner role and cannot bypass RLS.

## Not covered in this environment

- Redis rate limiting.
- Docker build and runtime.
- Browser automation and XSS behaviour.
- Load, soak and DoS behaviour.
- Backup restore.
- Dependency audits.
- External penetration test.

## Required tests for future phases

- Evidence: SHA-256 re-verification, original preservation, tenant isolation, custody events, case timeline reconstruction (covered by `test_cases.py` for the Phase 2 API).
- Intelligence: indicator provenance, correlation rules, false-positive handling.
- Financial: normalisation, graph construction, hypothesis labelling, no identity assertion.
- Campaign: clustering reproducibility, alternative hypotheses, human review.
- AI: model evaluation, calibration, fairness, reproducibility and prompt-injection resistance.
- Exchange: policy enforcement, jurisdiction checks and audit logging.
