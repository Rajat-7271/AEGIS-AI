-- Apply from aegis_windows_app after both fresh databases and runtime roles
-- exist on the approved staging-only instance. This file does not create roles.
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '30s';

DO $$
BEGIN
    IF current_database() <> 'aegis_windows_app'
       OR NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'aegis_windows_receipts')
       OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aisoc_app' AND rolcanlogin)
       OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_windows_receiver' AND rolcanlogin)
    THEN
        RAISE EXCEPTION 'Expected a dedicated pilot cluster and its two runtime logins';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolname IN ('aisoc_app', 'aegis_windows_receiver')
          AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
    ) OR EXISTS (
        SELECT 1 FROM pg_database
        WHERE datname IN ('aegis_windows_app', 'aegis_windows_receipts')
          AND (pg_has_role('aisoc_app', datdba, 'MEMBER') OR pg_has_role('aegis_windows_receiver', datdba, 'MEMBER'))
    ) OR pg_has_role('aisoc_app', 'aegis_windows_receiver', 'MEMBER')
      OR pg_has_role('aegis_windows_receiver', 'aisoc_app', 'MEMBER')
    THEN
        RAISE EXCEPTION 'Unsafe pilot runtime login or database ownership';
    END IF;
END
$$;

REVOKE CONNECT, TEMPORARY ON DATABASE aegis_windows_app FROM PUBLIC, aegis_windows_receiver;
REVOKE CONNECT, TEMPORARY ON DATABASE aegis_windows_receipts FROM PUBLIC, aisoc_app;
GRANT CONNECT ON DATABASE aegis_windows_app TO aisoc_app;
GRANT CONNECT ON DATABASE aegis_windows_receipts TO aegis_windows_receiver;

DO $$
BEGIN
    IF has_database_privilege('aegis_windows_receiver', 'aegis_windows_app', 'CONNECT')
       OR has_database_privilege('aisoc_app', 'aegis_windows_receipts', 'CONNECT')
    THEN
        RAISE EXCEPTION 'A pilot role still has access to the other database';
    END IF;
END
$$;
COMMIT;
