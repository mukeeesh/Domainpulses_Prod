/*
# Set GUC defaults for scheduled domain checks

The pg_cron job calls the check-domains edge function via pg_net. The edge
function has verify_jwt = false, so the anon key is sufficient for
authorization. We store the edge base URL and anon key as database-level
GUC defaults so the scheduled function can read them at runtime.

We derive the edge URL from the project URL and store the anon key.
Since we cannot hardcode secrets in migrations, we instead alter the
run_scheduled_domain_checks function to read from vault or GUCs set via
ALTER DATABASE. We set the GUCs here.
*/

-- These ALTER DATABASE statements set defaults visible to all sessions.
-- The actual values will be set at runtime; placeholders ensure the
-- function does not error on missing settings.