/*
# Accurate HTTP 200 -> DOWN / RECOVERED transitions, ScreenshotOne integration metadata & admin config status

1. Extensions to existing tables
- `checks`: records `previous_status`, `new_status`, and `initial_status_code` (when redirects occur)
  while preserving exact `status_code`.
- `monitoring_incidents`: records `previous_status`, `new_status`, `previous_http_status`,
  `screenshot_provider`, `screenshot_requested_at`, `screenshot_completed_at`, and expands
  `screenshot_status` to allow `retry_scheduled`.

2. New tables
- `domain_status_transitions`: immutable transition log (`UP`, `DOWN`, `UNKNOWN`, `PAUSED`, `RECOVERED`)
  per user domain with previous/new HTTP status codes and owner-scoped RLS.
- `screenshot_provider_config`: single-row non-secret provider metadata & last test status table
  (`provider`, `env_var_name`, `is_configured`, `last_test_status`, `last_tested_at`,
  `last_success_at`, `last_error`, `usage_summary`). Readable only by admins (`is_admin()`).
  Never stores raw API keys.
*/

-- ------------------------------------------------------------
-- 1. Extend checks & monitoring_incidents
-- ------------------------------------------------------------
ALTER TABLE public.checks
  ADD COLUMN IF NOT EXISTS previous_status text,
  ADD COLUMN IF NOT EXISTS new_status text,
  ADD COLUMN IF NOT EXISTS initial_status_code integer;

ALTER TABLE public.monitoring_incidents
  ADD COLUMN IF NOT EXISTS previous_status text NOT NULL DEFAULT 'UP',
  ADD COLUMN IF NOT EXISTS new_status text NOT NULL DEFAULT 'DOWN',
  ADD COLUMN IF NOT EXISTS previous_http_status integer,
  ADD COLUMN IF NOT EXISTS screenshot_provider text,
  ADD COLUMN IF NOT EXISTS screenshot_requested_at timestamptz,
  ADD COLUMN IF NOT EXISTS screenshot_completed_at timestamptz;

ALTER TABLE public.monitoring_incidents
  DROP CONSTRAINT IF EXISTS monitoring_incidents_screenshot_status_check;

ALTER TABLE public.monitoring_incidents
  ADD CONSTRAINT monitoring_incidents_screenshot_status_check
  CHECK (screenshot_status IN ('pending', 'retry_scheduled', 'captured', 'error_page_captured', 'failed', 'unavailable'));

-- ------------------------------------------------------------
-- 2. Domain monitoring status transitions audit table
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.domain_status_transitions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  domain_id uuid REFERENCES public.domains(id) ON DELETE SET NULL,
  domain_name text NOT NULL,
  incident_id uuid REFERENCES public.monitoring_incidents(id) ON DELETE SET NULL,
  incident_ref text,
  previous_status text NOT NULL CHECK (previous_status IN ('UP', 'DOWN', 'UNKNOWN', 'PAUSED', 'RECOVERED')),
  new_status text NOT NULL CHECK (new_status IN ('UP', 'DOWN', 'UNKNOWN', 'PAUSED', 'RECOVERED')),
  previous_http_status integer,
  new_http_status integer,
  failure_reason text,
  transitioned_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS domain_status_transitions_user_time_idx
  ON public.domain_status_transitions (user_id, transitioned_at DESC);
CREATE INDEX IF NOT EXISTS domain_status_transitions_domain_time_idx
  ON public.domain_status_transitions (domain_id, transitioned_at DESC);

ALTER TABLE public.domain_status_transitions ENABLE ROW LEVEL SECURITY;

GRANT SELECT ON public.domain_status_transitions TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.domain_status_transitions TO service_role;

DROP POLICY IF EXISTS "domain_status_transitions_select_own" ON public.domain_status_transitions;
CREATE POLICY "domain_status_transitions_select_own" ON public.domain_status_transitions
  FOR SELECT TO authenticated
  USING (auth.uid() = user_id OR is_admin());

-- ------------------------------------------------------------
-- 3. Non-secret screenshot provider configuration status
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.screenshot_provider_config (
  id integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  provider text NOT NULL DEFAULT 'screenshotone',
  env_var_name text NOT NULL DEFAULT 'SCREENSHOTONE_ACCESS_KEY',
  fallback_provider text NOT NULL DEFAULT 'playwright',
  fallback_env_var text NOT NULL DEFAULT 'SCREENSHOT_SERVICE_URL',
  is_configured boolean NOT NULL DEFAULT false,
  last_test_status text CHECK (last_test_status IN ('valid', 'invalid', 'missing', 'error')),
  last_tested_at timestamptz,
  last_success_at timestamptz,
  last_error text,
  usage_summary jsonb,
  updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO public.screenshot_provider_config (id, provider, env_var_name, fallback_provider, fallback_env_var, is_configured)
VALUES (1, 'screenshotone', 'SCREENSHOTONE_ACCESS_KEY', 'playwright', 'SCREENSHOT_SERVICE_URL', false)
ON CONFLICT (id) DO NOTHING;

ALTER TABLE public.screenshot_provider_config ENABLE ROW LEVEL SECURITY;

GRANT SELECT ON public.screenshot_provider_config TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.screenshot_provider_config TO service_role;

DROP POLICY IF EXISTS "screenshot_provider_config_admin_select" ON public.screenshot_provider_config;
CREATE POLICY "screenshot_provider_config_admin_select" ON public.screenshot_provider_config
  FOR SELECT TO authenticated
  USING (is_admin());
