/*
# Move pg_net extension registration to extensions schema

1. Security
- The pg_net extension is registered in the `public` schema (extnamespace = public).
- The security advisor flags this because extension metadata in public is exposed.
- pg_net creates its own `net` schema for its objects regardless of the SCHEMA clause,
  so the objects are already isolated — we only need to move the extension registration.
- Since pg_net does not support `ALTER EXTENSION ... SET SCHEMA`, we drop and recreate
  it with `SCHEMA extensions`, which sets extnamespace = extensions while keeping
  objects in the `net` schema.
2. Approach
- Drop the dependent `run_scheduled_domain_checks()` function first.
- Drop and recreate pg_net with `SCHEMA extensions`.
- Recreate the function with `search_path = public, net` (objects stay in net schema).
- Reschedule the cron job.
3. Notes
- No user data is affected.
*/

DROP FUNCTION IF EXISTS public.run_scheduled_domain_checks();
DROP EXTENSION IF EXISTS pg_net CASCADE;
CREATE EXTENSION pg_net SCHEMA extensions;

CREATE OR REPLACE FUNCTION public.run_scheduled_domain_checks()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, net
AS $$
DECLARE
  d RECORD;
  v_request_id bigint;
  v_status_code int;
  v_timed_out boolean;
  v_error_msg text;
  v_status text;
  v_error text;
  v_start timestamptz;
  v_elapsed_ms int;
  v_timeout_ms int := 10000;
  v_found boolean;
BEGIN
  FOR d IN SELECT id, url FROM domains WHERE enabled = true LOOP
    v_start := clock_timestamp();
    v_status := 'down';
    v_status_code := NULL;
    v_error := NULL;
    v_found := false;

    BEGIN
      v_request_id := net.http_get(
        url := d.url,
        headers := jsonb_build_object('User-Agent', 'DomainMonitor-Cron/1.0'),
        timeout_milliseconds := v_timeout_ms
      );

      FOR i IN 1..20 LOOP
        PERFORM pg_sleep(0.5);
        SELECT status_code, timed_out, error_msg
          INTO v_status_code, v_timed_out, v_error_msg
        FROM net._http_response WHERE id = v_request_id;
        GET DIAGNOSTICS v_found = ROW_COUNT;
        IF v_found THEN
          EXIT;
        END IF;
      END LOOP;

      v_elapsed_ms := EXTRACT(EPOCH FROM (clock_timestamp() - v_start)) * 1000;

      IF v_found THEN
        IF v_timed_out THEN
          v_error := 'Request timed out';
        ELSIF v_error_msg IS NOT NULL THEN
          v_error := v_error_msg;
        ELSIF v_status_code IS NOT NULL AND v_status_code >= 200 AND v_status_code < 400 THEN
          v_status := 'up';
        ELSE
          v_error := 'HTTP ' || COALESCE(v_status_code::text, 'unknown');
        END IF;
      ELSE
        v_error := 'No response within timeout';
      END IF;
    EXCEPTION WHEN OTHERS THEN
      v_elapsed_ms := EXTRACT(EPOCH FROM (clock_timestamp() - v_start)) * 1000;
      v_error := SQLERRM;
    END;

    INSERT INTO checks (domain_id, status, status_code, response_time_ms, error)
    VALUES (d.id, v_status, v_status_code, v_elapsed_ms, v_error);

    UPDATE domains
    SET last_status = v_status,
        last_status_code = v_status_code,
        last_response_time_ms = v_elapsed_ms,
        last_checked_at = now()
    WHERE id = d.id;
  END LOOP;
END;
$$;

REVOKE EXECUTE ON FUNCTION public.run_scheduled_domain_checks() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.run_scheduled_domain_checks() TO postgres;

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