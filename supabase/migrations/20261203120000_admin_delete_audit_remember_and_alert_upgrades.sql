/*
# Admin user deletion audit logs, email alert preferences, idempotency constraints & provider delivery states

1. Extensions to existing tables
- `profiles`: adds `email_alerts_enabled` boolean (default true) and grants column-level UPDATE
  to `authenticated` without relaxing restrictions on `role` or `membership_status`.
- `email_alerts`:
  - expands `delivery_status` to distinguish `queued`, `accepted`, `delivered`, `bounced`, `failed`, `not_configured`, `disabled`.
  - adds `idempotency_key` (unique when not null), `provider`, `provider_message_id`, `retry_count`, `last_attempt_at`.
- `monitoring_incidents`:
  - enforces at most one `OPEN` incident per `domain_id` (`monitoring_incidents_one_open_per_domain_uidx`) so concurrent cron/UI checks cannot duplicate active incidents or initial alerts.

2. New tables
- `admin_audit_logs`:
  - immutable audit log recording admin user deletions and admin actions (`admin_id`, `admin_email`, `action`, `target_user_id`, `target_email`, `details`, `created_at`).
  - `target_user_id` is stored without ON DELETE CASCADE so audit history survives user deletion.
  - RLS allows `SELECT` strictly for `is_admin()`. Writes occur only via `service_role`.
*/

-- ------------------------------------------------------------
-- 1. Profile notification preference toggle (enabled / disabled)
-- ------------------------------------------------------------
ALTER TABLE public.profiles
  ADD COLUMN IF NOT EXISTS email_alerts_enabled boolean NOT NULL DEFAULT true;

GRANT UPDATE (full_name, alert_email, email_alerts_enabled, updated_at)
  ON public.profiles TO authenticated;

-- ------------------------------------------------------------
-- 2. Email alerts: delivery states, provider IDs, retries & idempotency
-- ------------------------------------------------------------
ALTER TABLE public.email_alerts
  ADD COLUMN IF NOT EXISTS idempotency_key text,
  ADD COLUMN IF NOT EXISTS provider text NOT NULL DEFAULT 'resend',
  ADD COLUMN IF NOT EXISTS provider_message_id text,
  ADD COLUMN IF NOT EXISTS retry_count integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS last_attempt_at timestamptz;

ALTER TABLE public.email_alerts
  DROP CONSTRAINT IF EXISTS email_alerts_delivery_status_check;

ALTER TABLE public.email_alerts
  ADD CONSTRAINT email_alerts_delivery_status_check
  CHECK (delivery_status IN ('queued', 'accepted', 'delivered', 'bounced', 'failed', 'not_configured', 'disabled', 'pending'));

CREATE UNIQUE INDEX IF NOT EXISTS email_alerts_idempotency_key_uidx
  ON public.email_alerts (idempotency_key)
  WHERE idempotency_key IS NOT NULL;

-- ------------------------------------------------------------
-- 3. Prevent duplicate OPEN incidents per monitored domain
-- ------------------------------------------------------------
CREATE UNIQUE INDEX IF NOT EXISTS monitoring_incidents_one_open_per_domain_uidx
  ON public.monitoring_incidents (domain_id)
  WHERE status = 'OPEN' AND domain_id IS NOT NULL;

-- ------------------------------------------------------------
-- 4. Admin audit logs (persists across target user deletion)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.admin_audit_logs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  admin_email text,
  action text NOT NULL,
  target_user_id uuid,
  target_email text,
  details jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS admin_audit_logs_created_idx
  ON public.admin_audit_logs (created_at DESC);

ALTER TABLE public.admin_audit_logs ENABLE ROW LEVEL SECURITY;

GRANT SELECT ON public.admin_audit_logs TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.admin_audit_logs TO service_role;

DROP POLICY IF EXISTS "admin_audit_logs_admin_select" ON public.admin_audit_logs;
CREATE POLICY "admin_audit_logs_admin_select" ON public.admin_audit_logs
  FOR SELECT TO authenticated
  USING (is_admin());
