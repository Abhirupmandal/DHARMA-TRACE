# Contributing to DHARMA TRACE

DHARMA TRACE is investigation-support infrastructure. Contributions must respect the ethical and legal boundaries in the README. Do not include real case data, real personal data, live credentials, or code that accesses systems without authorisation. Use synthetic data and lawfully available public intelligence.

## Canonical repository and current deviation

The project policy is **GitLab as the only remote**, with GitLab Issues, branches and Merge Requests for every change. The current clone was provided with a GitHub remote (`origin` pointing to GitHub) and no GitLab URL. Do not push to GitHub. Maintainers must create the canonical GitLab project, update `origin`, and mirror or migrate the history under their own control before merge-request workflows start. Issues and merge requests described in the backlog cannot be created until that remote exists.

## Workflow

1. **Issue** — create or select a GitLab issue from [docs/BACKLOG.md](docs/BACKLOG.md). An issue states the outcome, constraints, security impact and acceptance checks.
2. **Branch** — branch from the current mainline using:
   - `feat/<issue>-<short-name>` for features
   - `fix/<issue>-<short-name>` for fixes
   - `docs/<issue>-<short-name>` for documentation
   - `chore/<issue>-<short-name>` for tooling and maintenance
3. **Implement** in small commits that each build and make sense on their own.
4. **Test** — add or update automated tests for the changed behaviour. Run the smallest relevant checks, then the suite before opening a merge request.
5. **Merge request** — link the issue (`Closes #123`). Describe what changed, why, security implications, migration impact and exact test commands with results.
6. **Review** — at least one reviewer who did not write the change. Security-sensitive changes need a reviewer checking the threat model and secrets handling.
7. **CI** — all required GitLab CI jobs must pass. Never bypass or weaken a failing check without a recorded decision.
8. **Merge** — never commit directly to `main`. Squash or merge only after approval and green CI.

Do not commit secrets, `.env` files, database files, virtual environments, build output or dependency caches.

## Development setup

See the README quick start. Short version:

```bash
python scripts/generate_dev_env.py
# backend
cd apps/api
python -m venv .venv
pip install -e ".[dev]"
python -m ruff check dharma_trace tests
python -m pytest -q
# frontend
cd ../web
npm ci
npm run typecheck
npm run build
```

If disk space or cache permissions are constrained, point `npm_config_cache`, `TMP`, `TEMP`, `TMPDIR` and `PIP_CACHE_DIR` at a writable directory and keep it out of git (`.tmp/` is ignored).

## Code standards

### Python

- Python 3.11+ syntax, type hints on public functions, SQLAlchemy 2.0 typed mappings.
- Ruff rules `E`, `F`, `I`, `UP`, `B`; line length 110.
- Keep routers thin. Business rules belong in `services/`; cryptographic and token primitives belong in `security/`.
- Raise `AppError` subclasses for expected failures. Error messages must not leak whether another tenant, email or resource exists.
- Any new tenant-owned table needs: non-null `tenant_id`, an index, an explicit tenant predicate in every query, RLS policy in a migration, and tests proving another tenant cannot read or change it.
- Requests use Pydantic models that forbid unknown fields. Responses never include password hashes, wrapped keys, raw tokens or MFA seeds.
- Do not log secrets, raw tokens, passwords or full financial/personal records.

### TypeScript / Next.js

- Strict TypeScript. No `any` unless justified.
- All API access goes through `src/lib/api.ts` so CSRF headers, credentials and error envelopes stay consistent.
- Frontend permission checks are presentation only. The API remains the enforcement point.
- Every data view needs loading, empty and error states. Use the shared UI primitives.
- Use semantic labels, keyboard-accessible controls and visible focus states. Do not remove focus outlines.

### Database changes

- Add an Alembic revision; never edit an applied revision after it has been merged.
- Migrations must work on SQLite for local tests and PostgreSQL for deployment. Guard PostgreSQL-only DDL with a dialect check.
- Include RLS policies and indexes for new tenant tables. Include a downgrade path.
- Run `upgrade head`, `downgrade base`, `upgrade head` locally and report the result.

### API and standards changes

- Update `docs/API.md` and the OpenAPI description when endpoints or permissions change.
- Changes to files in `standards/schemas/` need a version decision. Breaking changes bump the schema version and add migration notes. Update synthetic examples and run `tests/test_standards.py`.
- Never weaken a schema to make an invalid finding pass. Confidence requires limitations; inferred relationships require review state and alternative hypotheses; relationships never support identity attribution in 0.1.0.

## Security review checklist for a merge request

- [ ] Does the change alter authentication, session, MFA, CSRF/CORS, permission or key handling? If yes, add tests for denial cases.
- [ ] Are all new queries scoped by tenant, including joins and aggregate counts?
- [ ] Are new inputs validated for type, length, encoding and unknown fields?
- [ ] Are errors generic enough to avoid cross-tenant or account enumeration?
- [ ] Are audit events added for new security-relevant actions, with no secret values in `details`?
- [ ] Are new secrets or keys read from configuration, never hard-coded or logged?
- [ ] Do tests cover both success and failure paths?
- [ ] Are documentation and threat model updated?

## Definition of done

- The change meets the linked issue's acceptance checks.
- Tests cover the changed logic and pass locally and in CI.
- Lint/typecheck/build pass.
- Documentation is updated.
- Security and ethical boundaries are respected.
- No unresolved high-severity review comments.
- The merge request records what was verified and what could not be verified in the author's environment.

## License

By contributing, you agree that your contributions are licensed under the Apache License 2.0.
