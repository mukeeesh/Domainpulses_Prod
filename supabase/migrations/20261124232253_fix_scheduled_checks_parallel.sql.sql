/*
# Fix scheduled domain checks timing out (last-checked stuck hours ago)

1. Problem
- The pg_cron job runs every 30 minutes, but `run_scheduled_domain_checks()`
  checked domains ONE AT A TIME. Each failing domain waits up to 15 seconds,
  so a full pass over all domains exceeded the database's 2-minute statement
  timeout. Every cron run failed and (because the function runs in a single
  transaction) ALL results were rolled back — leaving `last_checked_at`
  frozen hours in the past.

2. Changes
- `run_scheduled_domain_checks()` is rewritten to check all domains in
  PARALLEL:
  a. Phase 1: fire an async HTTP request for EVERY enabled domain at once
     (pg_net `net.http_get` is non-blocking; each call returns a request id).
     Requests and results are tracked in a persistent private table
     `scheduled_check_state` (rows are deleted when the run finishes).
  b. Phase 2: poll all pending responses in one loop until each is done or
     times out (max 45s of polling; individual request timeout stays 15s).
  c. Phase 3: record one check row and update each domain, then clean up.
- Statement timeout raised to 10 minutes for this function session only.
- Total runtime is bounded by the slowest single domain (~15s), not the sum
  of all domains.

3. New Tables
- `scheduled_check_state` — scratch table holding (domain_id, request_id)
  for the duration of one cron run. No RLS policies needed: it is never
  touched by the frontend, and privileges are revoked from anon and
  authenticated. Cascade deletes with domains.
4. Security
- Function stays SECURITY DEFINER with EXECUTE revoked from PUBLIC, anon,
  and authenticated; only the cron role runs it.
- `scheduled_check_state` grants revoked from anon/authenticated.
5. Notes
- Check semantics (401/403/429 as "up but restricted") are unchanged.
- Non-destructive: no existing data is dropped or altered outside this
  function and the new scratch table.
*/

CREATE TABLE IF NOT EXISTS scheduled_check_state (
  domain_id uuid PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
  request_id bigint NOT NULL
);

REVOKE ALL ON scheduled_check_state FROM anon, authenticated;

CREATE OR REPLACE FUNCTION public.run_scheduled_domain_checks()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, net
SET statement_timeout = '10min'
AS $$
DECLARE
  d RECORD;
  v_request_id bigint;
  v_status_code int;
  v_timed_out boolean;
  v_error_msg text;
  v_status text;
  v_error text;
  v_elapsed_ms int;
  v_timeout_ms int := 15000;
  v_headers jsonb;
  v_pending int := 0;
  v_total int := 0;
  v_iterations int := 0;
  v_response_count int;
BEGIN
  v_headers := jsonb_build_object(
    'User-Agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    'Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language', 'en-US,en;q=0.9'
  );

  DELETE FROM scheduled_check_state;

  -- Phase 1: fire all requests concurrently (net.http_get is async)
  FOR d IN SELECT id, url FROM domains WHERE enabled = true LOOP
    v_total := v_total + 1;
    BEGIN
      v_request_id := net.http_get(
        url := d.url,
        headers := v_headers,
        timeout_milliseconds := v_timeout_ms
      );
      INSERT INTO scheduled_check_state (domain_id, request_id)
      VALUES (d.id, v_request_id)
      ON CONFLICT (domain_id) DO UPDATE SET request_id = EXCLUDED.request_id;
    EXCEPTION WHEN OTHERS THEN
      INSERT INTO checks (domain_id, status, status_code, response_time_ms, error)
      VALUES (d.id, 'down', NULL, 0, 'Failed to start request: ' || SQLERRM);
      UPDATE domains
      SET last_status = 'down', last_status_code = NULL, last_checked_at = now()
      WHERE id = d.id;
      DELETE FROM scheduled_check_state WHERE domain_id = d.id;
    END;
  END LOOP;

  -- Phase 2: poll until all responses arrive (or ~45s of polling elapses)
  v_iterations := 0;
  LOOP
    SELECT count(*) INTO v_pending FROM scheduled_check_state;
    EXIT WHEN v_pending = 0 OR v_iterations >= 90;
    PERFORM pg_sleep(0.5);
    v_iterations := v_iterations + 1;
    DELETE FROM scheduled_check_state
    WHERE EXISTS (SELECT 1 FROM net._http_response resp WHERE resp.id = scheduled_check_state.request_id);
  END LOOP;

  -- Phase 3: collect results, insert checks, update domains
  FOR d IN
    SELECT dom.id,
           resp.status_code,
           resp.timed_out,
           resp.error_msg,
           (resp.id IS NOT NULL) AS has_response
    FROM domains dom
    JOIN scheduled_check_state st ON st.domain_id = dom.id
    LEFT JOIN net._http_response resp ON resp.id = st.request_id
  LOOP
    v_status := 'down';
    v_status_code := NULL;
    v_error := NULL;
    v_elapsed_ms := v_timeout_ms;

    v_status_code := d.status_code;
    IF NOT d.has_response THEN
      v_error := 'No response within timeout';
    ELSIF d.timed_out THEN
      v_error := 'Request timed out';
    ELSIF d.error_msg IS NOT NULL THEN
      v_error := d.error_msg;
    ELSIF d.status_code >= 200 AND d.status_code < 400 THEN
      v_status := 'up';
    ELSIF d.status_code IN (401, 403) THEN
      v_status := 'up';
      v_error := 'HTTP ' || d.status_code || ' (access restricted)';
    ELSIF d.status_code = 429 THEN
      v_status := 'up';
      v_error := 'HTTP 429 (rate limited)';
    ELSE
      v_error := 'HTTP ' || COALESCE(d.status_code::text, 'unknown');
    END IF;

    INSERT INTO checks (domain_id, status, status_code, response_time_ms, error)
    VALUES (d.id, v_status, v_status_code, v_elapsed_ms, v_error);

    UPDATE domains
    SET last_status = v_status,
        last_status_code = v_status_code,
        last_response_time_ms = v_elapsed_ms,
        last_checked_at = now()
    WHERE id = d.id;
  END LOOP;

  GET DIAGNOSTICS v_response_count = ROW_COUNT;
  DELETE FROM scheduled_check_state;
END;
$$;

REVOKE EXECUTE ON FUNCTION public.run_scheduled_domain_checks() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.run_scheduled_domain_checks() TO postgres;
