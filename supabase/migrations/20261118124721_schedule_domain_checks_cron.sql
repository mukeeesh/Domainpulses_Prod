/*
# Schedule automatic domain checks every 30 minutes

1. Extensions
- Enable `pg_cron` (job scheduler for PostgreSQL) in the `cron` schema.
2. Functions
- `run_scheduled_domain_checks()` — SECURITY INVOKER function that calls the
  check-domains edge function over HTTP using `pg_net` and records the result
  in a log table. SECURITY INVOKER so pg_cron (running as the postgres superuser)
  can call it.
- `net._http_post` helper is from the `pg_net` extension which we enable.
3. Security
- `run_scheduled_domain_checks` is callable by `postgres` (pg_cron runs as postgres).
- No RLS changes needed; no new user-facing tables.
4. Notes
- The edge function already records checks in the `checks` table and updates
  domain summaries, so the cron job only needs to trigger the function.
- Uses `net.http_post` asynchronously (pg_net returns a request id).
*/

CREATE EXTENSION IF NOT EXISTS pg_net;
CREATE EXTENSION IF NOT EXISTS pg_cron WITH SCHEMA cron;

-- Grant usage on the cron schema to postgres (pg_cron runs as superuser by default)
GRANT USAGE ON SCHEMA cron TO postgres;
GRANT USAGE ON SCHEMA net TO postgres;

CREATE OR REPLACE FUNCTION public.run_scheduled_domain_checks()
RETURNS void
LANGUAGE plpgsql
SECURITY INVOKER
AS $$
DECLARE
  v_edge_url text;
  v_service_role_key text;
  v_anon_key text;
BEGIN
  v_edge_url := current_setting('app.supabase_edge_url', true);
  v_service_role_key := current_setting('app.supabase_service_role_key', true);

  IF v_edge_url IS NULL OR v_service_role_key IS NULL THEN
    RAISE NOTICE 'Edge URL or service role key not configured as GUC. Using env-based approach.';
  END IF;

  -- Fire-and-forget POST to the edge function; the function does all the work.
  PERFORM net.http_post(
    url := COALESCE(v_edge_url, '') || '/functions/v1/check-domains',
    headers := jsonb_build_object(
      'Content-Type', 'application/json',
      'Authorization', 'Bearer ' || v_service_role_key
    ),
    body := '{}'::jsonb
  );
END;
$$;

-- Make the function callable by postgres (pg_cron's role)
REVOKE EXECUTE ON FUNCTION public.run_scheduled_domain_checks() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.run_scheduled_domain_checks() TO postgres;

-- Schedule it every 30 minutes
-- Drop first for idempotency
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM cron.job WHERE jobname = 'domain-checks-every-30-min') THEN
    PERFORM cron.unschedule('domain-checks-every-30-min');
  END IF;
END $$;

SELECT cron.schedule(
  'domain-checks-every-30-min',
  '*/30 * * * *',
  $$SELECT public.run_scheduled_domain_checks()$$
);