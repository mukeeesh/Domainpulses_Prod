/*
# Resend Webhook Idempotency & Incident Transition Fields

1. `public.resend_webhook_events`
   - Deduplicates incoming Resend/Svix webhook deliveries by `svix_id` so retries or duplicate webhook events never create duplicate `incident_events` or overwrite newer delivery states.
2. `public.email_alerts`
   - Adds `provider_event_at` to record the authoritative provider event timestamp from Resend webhooks.
3. `public.monitoring_incidents`
   - Adds `transition_type`, `tcp_status`, and `email_notification_status` for complete incident diagnostics and Incident tab rendering.
*/

CREATE TABLE IF NOT EXISTS public.resend_webhook_events (
  svix_id text PRIMARY KEY,
  event_type text NOT NULL,
  email_id text,
  alert_id uuid REFERENCES public.email_alerts(id) ON DELETE SET NULL,
  provider_created_at timestamptz,
  payload jsonb,
  processed_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS resend_webhook_events_email_id_idx
  ON public.resend_webhook_events (email_id)
  WHERE email_id IS NOT NULL;

ALTER TABLE public.resend_webhook_events ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.resend_webhook_events FROM PUBLIC, anon, authenticated;
GRANT ALL ON public.resend_webhook_events TO service_role;

ALTER TABLE public.email_alerts
  ADD COLUMN IF NOT EXISTS provider_event_at timestamptz;

ALTER TABLE public.monitoring_incidents
  ADD COLUMN IF NOT EXISTS transition_type text,
  ADD COLUMN IF NOT EXISTS tcp_status text,
  ADD COLUMN IF NOT EXISTS email_notification_status text;

UPDATE public.monitoring_incidents
SET
  transition_type = COALESCE(
    transition_type,
    CASE
      WHEN status = 'RESOLVED' THEN 'DOWN_TO_UP'
      ELSE 'UP_TO_DOWN'
    END
  ),
  tcp_status = COALESCE(
    tcp_status,
    CASE
      WHEN http_status IS NOT NULL THEN 'REACHABLE'
      WHEN failure_reason ILIKE '%timeout%' THEN 'CONNECTION_TIMEOUT'
      WHEN failure_reason ILIKE '%dns%' THEN 'DNS_FAILURE'
      ELSE 'CONNECTION_FAILURE'
    END
  )
WHERE transition_type IS NULL OR tcp_status IS NULL;
