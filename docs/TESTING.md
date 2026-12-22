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

Result at the last full run: `33` pytest tests passed; frontend typecheck and production build passed; Alembic round-trip passed on SQLite.

## Test coverage

- `test_health.py`: liveness, readiness and request ID.
- `test_auth.py`: registration, login, lockout, cookies, CSRF, Origin, refresh rotation/reuse, session revocation, MFA activation and replay.
- `test_rbac_tenant_isolation.py`: role denials, cross-tenant member access and audit access.
- `test_mfa.py`: enrolment, activation, recovery codes, replay and disable.
- `test_audit_keys.py`: audit chain verification and tamper detection; key wrapping, AAD binding and rotation.
- `test_policy_limits.py`: password policy, rate limiting, headers and body limit.
- `test_standards.py`: schema and example validation, confidence and identity-attribution rules.

## Not covered in this environment

- PostgreSQL RLS and triggers.
- Redis rate limiting.
- Docker build and runtime.
- Browser automation and XSS behaviour.
- Load, soak and DoS behaviour.
- Backup restore.
- Dependency audits.
- External penetration test.

## Required tests for future phases

- Evidence: SHA-256 re-verification, original preservation, tenant isolation, custody events, timeline reconstruction.
- Intelligence: indicator provenance, correlation rules, false-positive handling.
- Financial: normalisation, graph construction, hypothesis labelling, no identity assertion.
- Campaign: clustering reproducibility, alternative hypotheses, human review.
- AI: model evaluation, calibration, fairness, reproducibility and prompt-injection resistance.
- Exchange: policy enforcement, jurisdiction checks and audit logging.
