/*
# Schedule Brand Watch discovery & email alerts every 30 minutes

1. Changes
- Unschedules the previous `brand-watch-every-6-hours` pg_cron job if present.
- Schedules `brand-watch-every-30-min` running every 30 minutes (`*/30 * * * *`)
  against the `brand-watch` Edge Function using existing Vault secrets
  (`domain_monitor_supabase_url` / `domain_monitor_supabase_anon_key`).
- Idempotent and non-destructive.
*/

SELECT cron.unschedule('brand-watch-every-6-hours')
WHERE EXISTS (SELECT 1 FROM cron.job WHERE jobname = 'brand-watch-every-6-hours');

SELECT cron.unschedule('brand-watch-every-30-min')
WHERE EXISTS (SELECT 1 FROM cron.job WHERE jobname = 'brand-watch-every-30-min');

SELECT cron.schedule(
  'brand-watch-every-30-min',
  '*/30 * * * *',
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
