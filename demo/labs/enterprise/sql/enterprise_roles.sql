-- AXIS enterprise role hardening.
-- This script is executed by the PostgreSQL container bootstrap superuser.
-- AXIS runtime uses certificate authentication as axis_executor, not a
-- password-authenticated bootstrap or migration role.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'migration_admin') THEN
        CREATE ROLE migration_admin LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'axis_executor') THEN
        CREATE ROLE axis_executor LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_readonly') THEN
        CREATE ROLE app_readonly LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
    END IF;
END
$$;

REVOKE ALL ON DATABASE prod_main FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

GRANT CONNECT ON DATABASE prod_main TO migration_admin;
GRANT CONNECT ON DATABASE prod_main TO axis_executor;
GRANT CONNECT ON DATABASE prod_main TO app_readonly;

-- The runtime drift monitor must read pg_hba_file_rules. PostgreSQL 16 exposes
-- this through a catalog view backed by pg_hba_file_rules(), so the runtime
-- role needs explicit read/execute privileges on both objects. These grants
-- remain read-only and do not grant table, schema, replication, or
-- role-management privileges.
GRANT pg_read_all_settings TO axis_executor;
GRANT SELECT ON pg_catalog.pg_hba_file_rules TO axis_executor;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_hba_file_rules() TO axis_executor;

ALTER SCHEMA public OWNER TO migration_admin;
GRANT USAGE, CREATE ON SCHEMA public TO migration_admin;
GRANT USAGE ON SCHEMA public TO axis_executor;
GRANT USAGE ON SCHEMA public TO app_readonly;

-- Future demo tables are created by migration_admin. axis_executor can run
-- policy-approved DML, but cannot create, drop, alter, or own schema objects.
ALTER DEFAULT PRIVILEGES FOR ROLE migration_admin IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO axis_executor;
ALTER DEFAULT PRIVILEGES FOR ROLE migration_admin IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO axis_executor;

-- app_readonly proves direct app write bypass fails even from inside the DB network.
ALTER DEFAULT PRIVILEGES FOR ROLE migration_admin IN SCHEMA public
    GRANT SELECT ON TABLES TO app_readonly;
