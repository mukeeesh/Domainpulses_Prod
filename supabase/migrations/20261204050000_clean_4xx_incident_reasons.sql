/*
# Clean up reclassified HTTP 4xx incident failure_reason & legacy screenshot error messages

1. Normalizes `monitoring_incidents.failure_reason` on historical HTTP 400-499 rows
   closed by `20261204030000` so they read cleanly instead of raw appended tags.
2. Updates legacy `Screenshot microservice not configured (SCREENSHOT_SERVICE_URL / SCREENSHOT_API_KEY).`
   notices stored by earlier `check-domains` runs to reference `SCREENSHOTONE_ACCESS_KEY`.
*/

UPDATE public.monitoring_incidents
SET
  failure_reason = CASE
    WHEN http_status IS NOT NULL THEN 'HTTP ' || http_status::text || ' — Host reachable (reclassified from downtime)'
    ELSE 'Host reachable (reclassified from downtime)'
  END,
  updated_at = now()
WHERE failure_reason LIKE '%[Resolved: HTTP 4xx proves server is reachable]%';

UPDATE public.monitoring_incidents
SET
  screenshot_error = 'ScreenshotOne not configured yet (set SCREENSHOTONE_ACCESS_KEY in Supabase Edge Function Secrets).',
  updated_at = now()
WHERE screenshot_error LIKE '%Screenshot microservice not configured (SCREENSHOT_SERVICE_URL / SCREENSHOT_API_KEY)%';
