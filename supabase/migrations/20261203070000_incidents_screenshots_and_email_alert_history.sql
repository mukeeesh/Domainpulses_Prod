/*
# Monitoring incidents, downtime screenshots, and rich email alert history

1. Extensions to existing tables
- `domains`: tracks `consecutive_failures`, `failure_threshold`, `last_success_at`,
  `last_failure_at`, `downtime_started_at`, `last_error`.
- `checks`: tracks `dns_status`, `tls_status`, `error_kind`, `attempt_count`.
- `email_alerts`: adds `incident_id`, `incident_ref`, `subject`, `recipient`,
  `delivery_status` while preserving all existing rows and RLS isolation.

2. New tables
- `monitoring_incidents`: one incident per ONLINE -> OFFLINE -> RESOLVED cycle,
  with human-readable `incident_ref` (`DP-INC-...`), HTTP/DNS/TLS diagnostics,
  screenshot storage metadata, and email dispatch flags.
- `incident_events`: chronological audit/timeline events per domain and incident.

3. Private Storage bucket & multi-tenant RLS
- Bucket `incident-screenshots` (private, 5 MiB limit, PNG/JPEG/WEBP only).
- Storage RLS restricts authenticated reads to `<auth.uid()>/...` paths (or admin).
- All tables enforce strict owner-scoped RLS (`auth.uid() = user_id OR is_admin()`).
*/

-- ------------------------------------------------------------
-- 1. Extend domains & checks with failure thresholds/diagnostics
-- ------------------------------------------------------------
ALTER TABLE public.domains
  ADD COLUMN IF NOT EXISTS consecutive_failures integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS failure_threshold integer NOT NULL DEFAULT 2,
  ADD COLUMN IF NOT EXISTS last_success_at timestamptz,
  ADD COLUMN IF NOT EXISTS last_failure_at timestamptz,
  ADD COLUMN IF NOT EXISTS downtime_started_at timestamptz,
  ADD COLUMN IF NOT EXISTS last_error text;

ALTER TABLE public.checks
  ADD COLUMN IF NOT EXISTS dns_status text,
  ADD COLUMN IF NOT EXISTS tls_status text,
  ADD COLUMN IF NOT EXISTS error_kind text,
  ADD COLUMN IF NOT EXISTS attempt_count integer NOT NULL DEFAULT 1;

-- ------------------------------------------------------------
-- 2. Monitoring incidents table
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.monitoring_incidents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  incident_ref text UNIQUE NOT NULL DEFAULT ('DP-INC-' || upper(substr(md5(random()::text || clock_timestamp()::text), 1, 6))),
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  domain_id uuid REFERENCES public.domains(id) ON DELETE SET NULL,
  domain_name text NOT NULL,
  status text NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'RESOLVED')),
  detected_at timestamptz NOT NULL DEFAULT now(),
  last_success_at timestamptz,
  recovered_at timestamptz,
  duration_seconds integer,
  http_status integer,
  response_time_ms integer,
  dns_status text,
  tls_status text,
  failure_reason text,
  recovery_http_status integer,
  recovery_response_time_ms integer,
  screenshot_path text,
  screenshot_status text NOT NULL DEFAULT 'pending' CHECK (screenshot_status IN ('pending', 'captured', 'error_page_captured', 'failed', 'unavailable')),
  screenshot_captured_at timestamptz,
  screenshot_error text,
  last_good_screenshot_path text,
  last_good_screenshot_at timestamptz,
  downtime_email_sent boolean NOT NULL DEFAULT false,
  recovery_email_sent boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS monitoring_incidents_user_detected_idx
  ON public.monitoring_incidents (user_id, detected_at DESC);
CREATE INDEX IF NOT EXISTS monitoring_incidents_domain_status_idx
  ON public.monitoring_incidents (domain_id, status, detected_at DESC);

ALTER TABLE public.monitoring_incidents ENABLE ROW LEVEL SECURITY;
GRANT SELECT ON public.monitoring_incidents TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.monitoring_incidents TO service_role;

DROP POLICY IF EXISTS "monitoring_incidents_select_own" ON public.monitoring_incidents;
CREATE POLICY "monitoring_incidents_select_own" ON public.monitoring_incidents FOR SELECT
TO authenticated USING (auth.uid() = user_id OR is_admin());

-- ------------------------------------------------------------
-- 3. Incident & domain lifecycle event timeline
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.incident_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL DEFAULT auth.uid() REFERENCES auth.users(id) ON DELETE CASCADE,
  domain_id uuid REFERENCES public.domains(id) ON DELETE SET NULL,
  domain_name text NOT NULL,
  incident_id uuid REFERENCES public.monitoring_incidents(id) ON DELETE CASCADE,
  incident_ref text,
  event_type text NOT NULL,
  title text NOT NULL,
  details jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS incident_events_user_created_idx
  ON public.incident_events (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS incident_events_incident_created_idx
  ON public.incident_events (incident_id, created_at ASC);

ALTER TABLE public.incident_events ENABLE ROW LEVEL SECURITY;
GRANT SELECT, INSERT ON public.incident_events TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.incident_events TO service_role;

DROP POLICY IF EXISTS "incident_events_select_own" ON public.incident_events;
CREATE POLICY "incident_events_select_own" ON public.incident_events FOR SELECT
TO authenticated USING (auth.uid() = user_id OR is_admin());

DROP POLICY IF EXISTS "incident_events_insert_own" ON public.incident_events;
CREATE POLICY "incident_events_insert_own" ON public.incident_events FOR INSERT
TO authenticated WITH CHECK (auth.uid() = user_id);

-- ------------------------------------------------------------
-- 4. Extend email_alerts for rich notification history
-- ------------------------------------------------------------
ALTER TABLE public.email_alerts
  ADD COLUMN IF NOT EXISTS incident_id uuid REFERENCES public.monitoring_incidents(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS incident_ref text,
  ADD COLUMN IF NOT EXISTS subject text,
  ADD COLUMN IF NOT EXISTS recipient text,
  ADD COLUMN IF NOT EXISTS delivery_status text NOT NULL DEFAULT 'pending';

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'email_alerts_delivery_status_check'
  ) THEN
    ALTER TABLE public.email_alerts
      ADD CONSTRAINT email_alerts_delivery_status_check
      CHECK (delivery_status IN ('pending', 'delivered', 'failed', 'not_configured'));
  END IF;
END $$;

UPDATE public.email_alerts
SET delivery_status = CASE WHEN sent_ok THEN 'delivered' ELSE 'failed' END
WHERE delivery_status = 'pending';

GRANT INSERT ON public.email_alerts TO authenticated;

DROP POLICY IF EXISTS "email_alerts_insert_own" ON public.email_alerts;
CREATE POLICY "email_alerts_insert_own" ON public.email_alerts FOR INSERT
TO authenticated WITH CHECK (auth.uid() = user_id);

-- ------------------------------------------------------------
-- 5. Private storage bucket & RLS for downtime screenshots
-- ------------------------------------------------------------
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
  'incident-screenshots',
  'incident-screenshots',
  false,
  5242880,
  ARRAY['image/png', 'image/jpeg', 'image/webp']
)
ON CONFLICT (id) DO UPDATE SET
  public = false,
  file_size_limit = 5242880,
  allowed_mime_types = ARRAY['image/png', 'image/jpeg', 'image/webp'];

DROP POLICY IF EXISTS "incident_screenshots_select_own" ON storage.objects;
CREATE POLICY "incident_screenshots_select_own" ON storage.objects FOR SELECT
TO authenticated USING (
  bucket_id = 'incident-screenshots'
  AND ((storage.foldername(name))[1] = auth.uid()::text OR is_admin())
);
