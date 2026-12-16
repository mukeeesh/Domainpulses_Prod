/*
# Recovery screenshots on online/offline transitions & Resend email lifecycle tracking

1. Extensions to `domains`
- `latest_screenshot_path`, `latest_screenshot_at`, `latest_screenshot_status`,
  `latest_screenshot_event`, `latest_screenshot_error` so DomainCard & DomainDetail
  display the latest screenshot captured whenever a domain goes offline OR online.

2. Extensions to `monitoring_incidents`
- `recovery_screenshot_path`, `recovery_screenshot_provider`, `recovery_screenshot_status`,
  `recovery_screenshot_captured_at`, `recovery_screenshot_error`.
- Allow `previous_status` / `new_status` transition consistency (`UP`, `DOWN`, `RECOVERED`, `UNKNOWN`).

3. Extensions to `email_alerts`
- Full delivery lifecycle states: `pending`, `queued`, `accepted`, `delivered`, `bounced`,
  `failed`, `retry_scheduled`, `not_configured`, `disabled`.
- Columns: `sender_email`, `provider_response`, `accepted_at`, `delivered_at`,
  `bounced_at`, `failed_at`, `next_retry_at`, `permanent_failure`.

4. New Table `email_provider_config`
- Single-row non-secret Resend status/verification table (`is_admin()` SELECT).
*/

-- 1. Domains latest screenshot metadata + 3-layer monitoring + custom health check URL/headers
ALTER TABLE public.domains
  ADD COLUMN IF NOT EXISTS latest_screenshot_path text,
  ADD COLUMN IF NOT EXISTS latest_screenshot_at timestamptz,
  ADD COLUMN IF NOT EXISTS latest_screenshot_status text,
  ADD COLUMN IF NOT EXISTS latest_screenshot_event text,
  ADD COLUMN IF NOT EXISTS latest_screenshot_error text,
  ADD COLUMN IF NOT EXISTS network_status text NOT NULL DEFAULT 'UNKNOWN',
  ADD COLUMN IF NOT EXISTS http_status_label text NOT NULL DEFAULT 'UNKNOWN',
  ADD COLUMN IF NOT EXISTS health_check_url text,
  ADD COLUMN IF NOT EXISTS custom_headers jsonb;

ALTER TABLE public.checks
  ADD COLUMN IF NOT EXISTS network_status text,
  ADD COLUMN IF NOT EXISTS http_status_label text;

ALTER TABLE public.domain_status_transitions
  DROP CONSTRAINT IF EXISTS domain_status_transitions_previous_status_check,
  DROP CONSTRAINT IF EXISTS domain_status_transitions_new_status_check;

ALTER TABLE public.domain_status_transitions
  ADD CONSTRAINT domain_status_transitions_previous_status_check
  CHECK (previous_status IN ('UP', 'DOWN', 'UNKNOWN', 'PAUSED', 'RECOVERED', 'REDIRECTED', 'RESTRICTED', 'DEGRADED', 'RATE_LIMITED', 'SERVER_ERROR', 'SSL_ERROR')),
  ADD CONSTRAINT domain_status_transitions_new_status_check
  CHECK (new_status IN ('UP', 'DOWN', 'UNKNOWN', 'PAUSED', 'RECOVERED', 'REDIRECTED', 'RESTRICTED', 'DEGRADED', 'RATE_LIMITED', 'SERVER_ERROR', 'SSL_ERROR'));

-- Backfill network_status and http_status_label accurately for existing rows
UPDATE public.domains
SET
  network_status = CASE
    WHEN last_status_code IS NOT NULL AND last_status_code >= 200 AND last_status_code < 600 THEN 'ONLINE'
    WHEN transport_status LIKE 'REACHABLE%' OR transport_status = 'SERVER_ERROR' THEN 'ONLINE'
    WHEN last_status = 'up' THEN 'ONLINE'
    WHEN last_status = 'down' THEN 'OFFLINE'
    ELSE 'UNKNOWN'
  END,
  http_status_label = CASE
    WHEN last_status_code BETWEEN 200 AND 299 THEN 'UP'
    WHEN last_status_code BETWEEN 300 AND 399 THEN 'REDIRECTED'
    WHEN last_status_code IN (401, 403) THEN 'RESTRICTED'
    WHEN last_status_code = 429 THEN 'RATE_LIMITED'
    WHEN last_status_code BETWEEN 400 AND 499 THEN 'DEGRADED'
    WHEN last_status_code BETWEEN 500 AND 599 THEN 'SERVER_ERROR'
    WHEN transport_status = 'TLS_ERROR' THEN 'SSL_ERROR'
    WHEN last_status = 'down' THEN 'DOWN'
    ELSE 'UNKNOWN'
  END;

UPDATE public.checks
SET
  network_status = CASE
    WHEN status_code IS NOT NULL AND status_code >= 200 AND status_code < 600 THEN 'ONLINE'
    WHEN status = 'up' THEN 'ONLINE'
    ELSE 'OFFLINE'
  END,
  http_status_label = CASE
    WHEN status_code BETWEEN 200 AND 299 THEN 'UP'
    WHEN status_code BETWEEN 300 AND 399 THEN 'REDIRECTED'
    WHEN status_code IN (401, 403) THEN 'RESTRICTED'
    WHEN status_code = 429 THEN 'RATE_LIMITED'
    WHEN status_code BETWEEN 400 AND 499 THEN 'DEGRADED'
    WHEN status_code BETWEEN 500 AND 599 THEN 'SERVER_ERROR'
    WHEN transport_status = 'TLS_ERROR' THEN 'SSL_ERROR'
    ELSE 'DOWN'
  END
WHERE network_status IS NULL OR http_status_label IS NULL;

-- 2. Monitoring incidents recovery screenshot metadata
ALTER TABLE public.monitoring_incidents
  ADD COLUMN IF NOT EXISTS recovery_screenshot_path text,
  ADD COLUMN IF NOT EXISTS recovery_screenshot_provider text,
  ADD COLUMN IF NOT EXISTS recovery_screenshot_status text,
  ADD COLUMN IF NOT EXISTS recovery_screenshot_captured_at timestamptz,
  ADD COLUMN IF NOT EXISTS recovery_screenshot_error text;

-- 3. Email alerts delivery lifecycle columns & constraint
ALTER TABLE public.email_alerts
  ADD COLUMN IF NOT EXISTS sender_email text,
  ADD COLUMN IF NOT EXISTS provider_response jsonb,
  ADD COLUMN IF NOT EXISTS accepted_at timestamptz,
  ADD COLUMN IF NOT EXISTS delivered_at timestamptz,
  ADD COLUMN IF NOT EXISTS bounced_at timestamptz,
  ADD COLUMN IF NOT EXISTS failed_at timestamptz,
  ADD COLUMN IF NOT EXISTS next_retry_at timestamptz,
  ADD COLUMN IF NOT EXISTS permanent_failure boolean NOT NULL DEFAULT false;

ALTER TABLE public.email_alerts
  DROP CONSTRAINT IF EXISTS email_alerts_delivery_status_check;

ALTER TABLE public.email_alerts
  ADD CONSTRAINT email_alerts_delivery_status_check
  CHECK (delivery_status IN (
    'pending',
    'queued',
    'accepted',
    'delivered',
    'bounced',
    'failed',
    'retry_scheduled',
    'not_configured',
    'disabled'
  ));

CREATE INDEX IF NOT EXISTS email_alerts_provider_message_id_idx
  ON public.email_alerts (provider_message_id)
  WHERE provider_message_id IS NOT NULL;

-- Backfill accepted_at/failed_at for existing records cleanly
UPDATE public.email_alerts
SET accepted_at = COALESCE(accepted_at, last_attempt_at, created_at)
WHERE delivery_status IN ('accepted', 'delivered') AND accepted_at IS NULL;

UPDATE public.email_alerts
SET failed_at = COALESCE(failed_at, last_attempt_at, created_at)
WHERE delivery_status IN ('failed', 'bounced') AND failed_at IS NULL;

-- 4. Non-secret Resend provider config & verification status table
CREATE TABLE IF NOT EXISTS public.email_provider_config (
  id integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  provider text NOT NULL DEFAULT 'resend',
  from_email text,
  sender_domain text,
  domain_verified boolean NOT NULL DEFAULT false,
  domain_status text NOT NULL DEFAULT 'unknown',
  webhook_configured boolean NOT NULL DEFAULT false,
  last_accepted_at timestamptz,
  last_delivered_at timestamptz,
  last_failed_at timestamptz,
  last_error text,
  domains_snapshot jsonb,
  updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO public.email_provider_config (id, provider)
VALUES (1, 'resend')
ON CONFLICT (id) DO NOTHING;

ALTER TABLE public.email_provider_config ENABLE ROW LEVEL SECURITY;
GRANT SELECT ON public.email_provider_config TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.email_provider_config TO service_role;

DROP POLICY IF EXISTS "email_provider_config_select_all" ON public.email_provider_config;
CREATE POLICY "email_provider_config_select_all" ON public.email_provider_config
  FOR SELECT TO authenticated
  USING (true);
