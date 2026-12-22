-- Read-only PostgreSQL role for the FastAPI SOC backend.
-- The backend only reads views inside the mart schema and cannot mutate warehouse tables.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'soc_api_ro') THEN
    CREATE ROLE soc_api_ro LOGIN PASSWORD 'soc_api_readonly_change_me';
  END IF;
END
$$;

REVOKE ALL ON SCHEMA public, stg, dw, mart FROM soc_api_ro;
GRANT USAGE ON SCHEMA mart TO soc_api_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA mart TO soc_api_ro;
ALTER DEFAULT PRIVILEGES IN SCHEMA mart GRANT SELECT ON TABLES TO soc_api_ro;
