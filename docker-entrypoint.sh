#!/bin/bash
set -e

echo "=== Running Prisma Migrations as wholesalehub_migrator ==="
DATABASE_URL="$MIGRATION_DATABASE_URL" npx prisma migrate deploy

echo "=== Applying PostgreSQL Row-Level Security & Policies ==="
PGPASSWORD="$MIGRATOR_PASSWORD" psql -h "$DB_HOST" -U wholesalehub_migrator -d wholesalehub -f prisma/setup-rls.sql -c "CALL apply_tenant_rls_policies();"

echo "=== Starting WholesaleHub NestJS API ==="
exec node dist/main
