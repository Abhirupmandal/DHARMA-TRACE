# DHARMA TRACE — Deployment Guide

## Local development

Use `compose.yaml` or run the API and web app directly. See the README quick start.

```bash
docker compose up --build
```

Published ports bind to `127.0.0.1`: web `3000`, API `8000`. PostgreSQL and Redis are internal to the Compose network.

## Environment variables

Required for any environment:

- `DHARMA_DATABASE_URL` — PostgreSQL URL in production; SQLite only for local development/tests.
- `DHARMA_JWT_SECRET` — at least 32 characters.
- `DHARMA_MASTER_KEY` — base64-encoded 32 bytes.
- `DHARMA_MFA_KEY` — base64-encoded 32 bytes.
- `DHARMA_CORS_ORIGINS` — explicit web origin(s), not `*`.
- `DHARMA_ALLOWED_HOSTS` — host allowlist.
- `DHARMA_SECURE_COOKIES=true` in production.

Optional: `DHARMA_REDIS_URL`, `DHARMA_DATABASE_POOL_SIZE`, `DHARMA_DATABASE_MAX_OVERFLOW`, log level and rate-limit overrides.

Integrity checkpoints:

- `DHARMA_CHECKPOINT_KEY` — base64-encoded 32 bytes. Signs checkpoint files. When unset, the API derives a dedicated signing key from `DHARMA_MASTER_KEY`.
- `DHARMA_CHECKPOINT_STORAGE_ROOT` — checkpoint directory. Default `./.checkpoints`.
- Keep this directory outside the control-plane database and outside the evidence store. Put it on storage that the database administrator cannot change. If the checkpoint key is lost, existing checkpoints still verify only after the key is restored; keep the key in the secret manager and back it up.

## Production requirements

- TLS termination in front of both services.
- Non-superuser, non-owner, `NOBYPASSRLS` database role for the API.
- Separate migrator role for Alembic.
- Managed Redis for shared rate limiting.
- Secret manager rather than `.env` files.
- Database encryption, backups and tested restores.
- Centralised logging and monitoring.
- Checkpoint storage and backup outside the API host, with a tested restore.
- KMS/HSM-backed key wrapping before pilot.

## Not yet defined

Terraform, Kubernetes, managed-cloud specifics and ingress configuration are not implemented. Add them only when an operational pilot justifies the complexity.
