/*
# Schedule periodic brand-watch discovery runs

1. Changes
- Adds a pg_cron job running `net.http_post` against the brand-watch edge
  function every 6 hours. The function handles discovery (crt.sh certificate
  transparency search across all active brand keywords), RDAP enrichment,
  risk classification, dedup storage, and email alerts for new high-risk
  findings — all inside the edge function, so the cron trigger is a single
  non-blocking HTTP call.
- The project URL and anon key come from the same Vault secrets the
  scheduled domain checks already use (domain_monitor_supabase_url /
  domain_monitor_supabase_anon_key).
2. Security
- The job's HTTP call uses the anon key, matching the existing check-domains
  cron pattern; verify_jwt is false for this public trigger by design.
3. Notes
- Idempotent: uses cron.unschedule IF EXISTS before scheduling.
- Non-destructive.
*/

SELECT cron.unschedule('brand-watch-every-6-hours')
WHERE EXISTS (SELECT 1 FROM cron.job WHERE jobname = 'brand-watch-every-6-hours');

SELECT cron.schedule(
  'brand-watch-every-6-hours',
  '0 */6 * * *',
  $$
  SELECT net.http_post(
    url := (SELECT decrypted_secret FROM vault.decrypted_secrets WHERE name = 'domain_monitor_supabase_url') || '/functions/v1/brand-watch',
    headers := jsonb_build_object(
      'Authorization', 'Bearer ' || (SELECT decrypted_secret FROM vault.decrypted_secrets WHERE name = 'domain_monitor_supabase_anon_key'),
      'Content-Type', 'application/json'
    ),
    body := '{}'::jsonb,
    timeout_milliseconds := 120000
  );
  $$
);
