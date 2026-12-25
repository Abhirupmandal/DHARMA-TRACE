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
- `DHARMA_CHECKPOINT_INTERVAL_SECONDS` — interval for the checkpoint job loop. Default `3600`.
- Keep this directory outside the control-plane database and outside the evidence store. Put it on storage that the database administrator cannot change. If the checkpoint key is lost, existing checkpoints still verify only after the key is restored; keep the key in the secret manager and back it up.
- Run the checkpoint job as a separate process with the same environment and checkpoint directory. Use `python -m dharma_trace.cli checkpoints run` for a continuous loop, or `--once` from cron, a systemd timer or a Kubernetes CronJob. In `compose.yaml`, the `checkpoint-job` service runs the loop and shares the `checkpoint-data` volume with the API.

Integrity alerts:

- Alerts are always stored for owners and auditors in the workspace and can be read with `GET /api/v1/integrity-alerts`.
- Optional email: `DHARMA_SMTP_HOST`, `DHARMA_SMTP_FROM` (required to send), `DHARMA_SMTP_PORT` (default `587`), `DHARMA_SMTP_USERNAME`, `DHARMA_SMTP_PASSWORD`, `DHARMA_SMTP_STARTTLS` (default `true`).
- Optional webhook: `DHARMA_ALERT_WEBHOOK_URL` — receives a JSON `POST` for each alert cycle.
- `DHARMA_ALERT_TIMEOUT_SECONDS` — timeout for email and webhook delivery. Default `10`.
- Keep SMTP credentials in the secret manager. The job never writes them to alerts or audit events.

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
