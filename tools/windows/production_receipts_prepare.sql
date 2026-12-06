-- Prepare only the new, dedicated receipt database after separate approval.
\set ON_ERROR_STOP on
DO $guard$
BEGIN
    IF current_database() <> 'aegis_windows_receipts' THEN
        RAISE EXCEPTION 'Expected the dedicated aegis_windows_receipts database';
    END IF;
END
$guard$;

-- Reuse the tested v2 receipt schema. This file must never target legacy staging.
\ir staging_postgres_epoch_schema.sql

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DO $roles$
DECLARE
    capability text;
BEGIN
    FOREACH capability IN ARRAY ARRAY['aegis_windows_receipt_delivery', 'aegis_windows_receipt_status'] LOOP
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = capability) THEN
            EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOBYPASSRLS', capability);
        ELSIF EXISTS (
            SELECT FROM pg_roles WHERE rolname = capability
              AND (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
        ) THEN
            RAISE EXCEPTION 'Unsafe receipt capability role: %', capability;
        END IF;
    END LOOP;
END
$roles$;

-- Grant login membership separately to distinct, restricted identities.
REVOKE UPDATE (delivered_at) ON windows_pilot.security_events_v2 FROM windows_security_receiver;
DROP POLICY IF EXISTS receiver_ack_delivery ON windows_pilot.security_events_v2;

GRANT USAGE ON SCHEMA windows_pilot TO aegis_windows_receipt_delivery, aegis_windows_receipt_status;
GRANT SELECT ON windows_pilot.security_events_v2 TO aegis_windows_receipt_delivery;
GRANT SELECT (device_id, channel, source_epoch, record_id, event_id, event_json, received_at)
    ON windows_pilot.security_events_v2 TO aegis_windows_receipt_status;
GRANT UPDATE (delivered_at) ON windows_pilot.security_events_v2 TO aegis_windows_receipt_delivery;

DROP POLICY IF EXISTS production_receipt_status ON windows_pilot.security_events_v2;
CREATE POLICY production_receipt_status ON windows_pilot.security_events_v2 FOR SELECT
    TO aegis_windows_receipt_status
    USING (device_id = current_setting('app.windows_device_id', true));

DROP POLICY IF EXISTS production_receipt_delivery_read ON windows_pilot.security_events_v2;
CREATE POLICY production_receipt_delivery_read ON windows_pilot.security_events_v2 FOR SELECT
    TO aegis_windows_receipt_delivery
    USING (
        device_id = current_setting('app.windows_device_id', true)
        AND delivery_tenant::text = current_setting('app.windows_delivery_tenant', true)
        AND delivery_connector::text = current_setting('app.windows_delivery_connector', true)
    );

DROP POLICY IF EXISTS production_receipt_delivery_ack ON windows_pilot.security_events_v2;
CREATE POLICY production_receipt_delivery_ack ON windows_pilot.security_events_v2 FOR UPDATE
    TO aegis_windows_receipt_delivery
    USING (
        device_id = current_setting('app.windows_device_id', true)
        AND delivery_tenant::text = current_setting('app.windows_delivery_tenant', true)
        AND delivery_connector::text = current_setting('app.windows_delivery_connector', true)
        AND delivery_id IS NOT NULL AND delivered_at IS NULL
    )
    WITH CHECK (
        device_id = current_setting('app.windows_device_id', true)
        AND delivery_tenant::text = current_setting('app.windows_delivery_tenant', true)
        AND delivery_connector::text = current_setting('app.windows_delivery_connector', true)
        AND delivery_id IS NOT NULL AND delivered_at IS NOT NULL
    );

ALTER TABLE windows_pilot.security_events_v2 FORCE ROW LEVEL SECURITY;
COMMIT;
