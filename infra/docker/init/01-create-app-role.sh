#!/bin/bash
set -e

# Create a non-superuser, non-owner role without BYPASSRLS for the API runtime.
# Migrations run as the owner (POSTGRES_USER) separately.
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<-EOSQL
    DO \$\$
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dharma_app') THEN
            CREATE ROLE dharma_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT PASSWORD '${POSTGRES_APP_PASSWORD:-dharma_app_secure_password_123!}';
        END IF;
    END
    \$\$;

    GRANT USAGE ON SCHEMA public TO dharma_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO dharma_app;
    GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO dharma_app;
    ALTER DEFAULT PRIVILEGES IN SCHEMA public
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO dharma_app;
EOSQL

echo "Created dharma_app role for API runtime."
