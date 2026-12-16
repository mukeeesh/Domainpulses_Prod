/*
# Fix scheduled checks: call the check-domains edge function from cron

1. Problem
- The previous rewrite fired pg_net requests and polled for responses inside
  the same transaction. pg_net only starts sending after the transaction
  commits, so the poll loop saw no responses and every domain was marked
  down. (The original sequential version timed out at 2 minutes instead.)
2. Fix
- `run_scheduled_domain_checks()` now makes ONE non-blocking pg_net call to
  the existing `check-domains` edge function, which performs all domain
  checks in parallel with browser-like headers and writes results itself.
  The function returns immediately; the HTTP work happens outside the
  transaction, so pg_net fires it correctly.
- The project URL and anon key are read from Vault (encrypted storage), not
  hardcoded, using `vault.decrypted_secrets`. If Vault secrets are missing,
  the function raises a clear error instead of silently failing.
3. Security
- EXECUTE revoked from PUBLIC, anon, authenticated; granted to postgres
  (the role pg_cron runs as). Function remains SECURITY DEFINER.
- Vault secret names are documented: domain_monitor_supabase_url and
  domain_monitor_supabase_anon_key (must be created once in Vault).
4. Notes
- The scratch table scheduled_check_state is no longer used; it is dropped.
- Non-destructive to existing data.
*/

DROP TABLE IF EXISTS scheduled_check_state;

CREATE OR REPLACE FUNCTION public.run_scheduled_domain_checks()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, vault, net
SET statement_timeout = '30s'
AS $$
DECLARE
  v_url text;
  v_anon_key text;
  v_request_id bigint;
BEGIN
  SELECT decrypted_secret INTO v_url
  FROM vault.decrypted_secrets
  WHERE name = 'domain_monitor_supabase_url'
  LIMIT 1;

  SELECT decrypted_secret INTO v_anon_key
  FROM vault.decrypted_secrets
  WHERE name = 'domain_monitor_supabase_anon_key'
  LIMIT 1;

  IF v_url IS NULL OR v_anon_key IS NULL THEN
    RAISE EXCEPTION 'Vault secrets domain_monitor_supabase_url / domain_monitor_supabase_anon_key are not configured';
  END IF;

  -- Single non-blocking call; pg_net sends it once this transaction commits.
  v_request_id := net.http_post(
    url := v_url || '/functions/v1/check-domains',
    headers := jsonb_build_object(
      'Authorization', 'Bearer ' || v_anon_key,
      'Content-Type', 'application/json'
    ),
    body := jsonb_build_object('trigger', 'cron'),
    timeout_milliseconds := 60000
  );

  IF v_request_id IS NULL THEN
    RAISE EXCEPTION 'Failed to enqueue check-domains request';
  END IF;
END;
$$;

REVOKE EXECUTE ON FUNCTION public.run_scheduled_domain_checks() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.run_scheduled_domain_checks() TO postgres;
