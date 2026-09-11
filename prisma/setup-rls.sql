-- ==============================================================================
-- WholesaleHub Multi-Tenant Roles, Permissions & RLS Setup
-- ==============================================================================

-- 1. Create Migration/Owner Role (runs DDL, owns tables)
-- In production, roles and passwords should be provisioned via DBA / environment secrets.
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'wholesalehub_migrator') THEN
    CREATE ROLE wholesalehub_migrator WITH LOGIN PASSWORD 'REPLACE_WITH_MIGRATOR_PASSWORD';
  END IF;
END
$$;

GRANT ALL PRIVILEGES ON DATABASE wholesalehub TO wholesalehub_migrator;

-- 2. Create Application Role (runs DML, non-owner strictly subjected to RLS)
-- In production, roles and passwords should be provisioned via DBA / environment secrets.
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'wholesalehub_app') THEN
    CREATE ROLE wholesalehub_app WITH LOGIN PASSWORD 'REPLACE_WITH_APP_PASSWORD';
  END IF;
END
$$;

GRANT CONNECT ON DATABASE wholesalehub TO wholesalehub_app;

-- 3. Schema Permissions in wholesalehub database
GRANT USAGE, CREATE ON SCHEMA public TO wholesalehub_migrator;
GRANT USAGE ON SCHEMA public TO wholesalehub_app;

-- Set default privileges for all FUTURE tables and sequences created by wholesalehub_migrator
ALTER DEFAULT PRIVILEGES FOR ROLE wholesalehub_migrator IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO wholesalehub_app;

ALTER DEFAULT PRIVILEGES FOR ROLE wholesalehub_migrator IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO wholesalehub_app;

-- ==============================================================================
-- Helper Script to Apply RLS + FORCE RLS on All Tenant Tables Post-Migration
-- ==============================================================================

CREATE OR REPLACE PROCEDURE apply_tenant_rls_policies()
LANGUAGE plpgsql
AS $$
DECLARE
    tbl text;
    direct_tenant_tables text[] := ARRAY[
        'products',
        'customers',
        'orders',
        'ledger_entries',
        'inventory_movements',
        'payments'
    ];
BEGIN
    -- 1. Direct tenant tables containing organization_id column
    FOREACH tbl IN ARRAY direct_tenant_tables LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', tbl);
        
        -- Drop policy if exists to make rerun idempotent
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I;', tbl);
        
        EXECUTE format('
            CREATE POLICY tenant_isolation ON %I
            USING (organization_id = NULLIF(current_setting(''app.current_org_id'', true), '''')::uuid);
        ', tbl);
    END LOOP;

    -- 2. Indirect tenant tables (order_items links to orders via order_id)
    ALTER TABLE order_items ENABLE ROW LEVEL SECURITY;
    ALTER TABLE order_items FORCE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS tenant_isolation ON order_items;
    CREATE POLICY tenant_isolation ON order_items
    USING (
        EXISTS (
            SELECT 1 FROM orders o
            WHERE o.id = order_items.order_id
              AND o.organization_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid
        )
    );
END;
$$;
