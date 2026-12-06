-- Install once with the migration owner on an approved synthetic canary target.
-- Keep these reservations for the lifetime of the single authorized campaign.
BEGIN;

CREATE TABLE public.synthetic_ai_canary_attempts (
    slot text PRIMARY KEY CHECK (slot IN (
        'copilot-json', 'copilot-ndjson',
        'investigation-1', 'investigation-2', 'investigation-3'
    )),
    reserved_at timestamptz NOT NULL DEFAULT now()
);

REVOKE ALL ON public.synthetic_ai_canary_attempts FROM PUBLIC, anon, authenticated, service_role, aisoc_app;
GRANT INSERT (slot), SELECT (slot) ON public.synthetic_ai_canary_attempts TO aisoc_app;

COMMIT;
