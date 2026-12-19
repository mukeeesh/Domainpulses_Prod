/*
# DP-025 — Self-Hosted Playwright Primary Screenshot Provider & Telemetry

1. Extend `public.screenshot_provider_config`:
   - `fallback_enabled` (boolean, default true) — backend-controlled toggle for optional ScreenshotOne fallback.
   - `browser_available` (boolean, nullable) — last verified Chromium availability from `/health`.
   - `avg_capture_duration_ms` (integer, nullable) — computed real average capture latency.
   - `storage_bytes_used` (bigint, nullable) — summed bytes from captured incident screenshots.
   - Switch default row (`id = 1`) metadata to primary = `playwright`, fallback = `screenshotone`
     (without removing historical `usage_summary` or erasing ScreenshotOne fallback configuration).

2. Extend `public.monitoring_incidents`:
   - `screenshot_duration_ms` (integer, nullable)
   - `screenshot_size_bytes` (integer, nullable)
   - `screenshot_format` (text, nullable, constrained to `'png' | 'jpeg'`)

3. Security:
   - Never stores raw API keys or secrets.
   - `screenshot_provider_config` remains readable strictly by verified admins (`is_admin()`).
   - Writes occur exclusively via service-role Edge Functions.
*/

ALTER TABLE public.screenshot_provider_config
  ADD COLUMN IF NOT EXISTS fallback_enabled boolean NOT NULL DEFAULT true,
  ADD COLUMN IF NOT EXISTS browser_available boolean,
  ADD COLUMN IF NOT EXISTS avg_capture_duration_ms integer,
  ADD COLUMN IF NOT EXISTS storage_bytes_used bigint;

ALTER TABLE public.screenshot_provider_config
  ALTER COLUMN provider SET DEFAULT 'playwright',
  ALTER COLUMN env_var_name SET DEFAULT 'SCREENSHOT_SERVICE_URL',
  ALTER COLUMN fallback_provider SET DEFAULT 'screenshotone',
  ALTER COLUMN fallback_env_var SET DEFAULT 'SCREENSHOTONE_ACCESS_KEY';

UPDATE public.screenshot_provider_config
SET
  provider = 'playwright',
  env_var_name = 'SCREENSHOT_SERVICE_URL',
  fallback_provider = 'screenshotone',
  fallback_env_var = 'SCREENSHOTONE_ACCESS_KEY',
  updated_at = now()
WHERE id = 1;

ALTER TABLE public.monitoring_incidents
  ADD COLUMN IF NOT EXISTS screenshot_duration_ms integer,
  ADD COLUMN IF NOT EXISTS screenshot_size_bytes integer,
  ADD COLUMN IF NOT EXISTS screenshot_format text;

ALTER TABLE public.monitoring_incidents
  DROP CONSTRAINT IF EXISTS monitoring_incidents_screenshot_format_check;

ALTER TABLE public.monitoring_incidents
  ADD CONSTRAINT monitoring_incidents_screenshot_format_check
  CHECK (screenshot_format IS NULL OR screenshot_format IN ('png', 'jpeg'));

-- Reaffirm admin-only SELECT and no client write access
REVOKE INSERT, UPDATE, DELETE ON TABLE public.screenshot_provider_config FROM PUBLIC, anon, authenticated;
DROP POLICY IF EXISTS "screenshot_provider_config_admin_select" ON public.screenshot_provider_config;
CREATE POLICY "screenshot_provider_config_admin_select" ON public.screenshot_provider_config
  FOR SELECT TO authenticated
  USING (is_admin());
