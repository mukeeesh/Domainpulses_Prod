/*
# Mandatory Email OTP Verification & Separate Organization-Domain Verification

1. Profile Verification State
- Email ownership verification (`email_verified`, `email_verified_at`, `verification_status`)
- Organization domain verification (`org_domain`, `org_domain_verified`, `org_domain_verified_at`, `org_verification_status`)
- Strictly separated: verifying a mailbox never grants organization-domain verification.
- Existing accounts are preserved (domains, checks, subscriptions, alert history untouched) and
  classified from `auth.users` evidence (`VERIFIED` only when confirmation evidence exists;
  otherwise `REVERIFICATION_REQUIRED` or `PENDING`).

2. Server-only OTP & Rate-Limit Tables
- `public.email_verification_otps`: stores keyed HMAC-SHA256 OTP hashes + salt, expiry, attempts,
  cooldown, delivery status (no plaintext OTP, no client grants).
- `public.otp_rate_limits`: per-email and per-IP rolling rate-limit counters (no client grants).

3. Organization Domain Verification Table
- `public.organization_domain_verifications`: DNS TXT challenge records, owner read-only after email verification,
  all writes performed by backend Edge Function via `service_role`.

4. Enforcement
- `is_email_verified()` helper and updated `is_admin()` (requires `email_verified = true`).
- `set_membership()` blocks activating PAID subscriptions for unverified accounts.
- RLS policies on protected tables enforce `is_email_verified()` so unverified users cannot access
  dashboard domains, monitoring, alerts, tickets, or protected data via direct API requests.
- `profiles` column-level UPDATE grants exclude all verification, role, and membership columns.
*/

-- ============================================================
-- 1. Extend profiles with email + org verification columns
-- ============================================================
ALTER TABLE public.profiles
  ADD COLUMN IF NOT EXISTS email_verified boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS email_verified_at timestamptz,
  ADD COLUMN IF NOT EXISTS verification_status text NOT NULL DEFAULT 'PENDING',
  ADD COLUMN IF NOT EXISTS org_domain text,
  ADD COLUMN IF NOT EXISTS org_domain_verified boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS org_domain_verified_at timestamptz,
  ADD COLUMN IF NOT EXISTS org_verification_status text NOT NULL DEFAULT 'UNVERIFIED';

ALTER TABLE public.profiles
  DROP CONSTRAINT IF EXISTS profiles_verification_status_check,
  DROP CONSTRAINT IF EXISTS profiles_org_verification_status_check;

ALTER TABLE public.profiles
  ADD CONSTRAINT profiles_verification_status_check
    CHECK (verification_status IN ('PENDING', 'VERIFIED', 'REVERIFICATION_REQUIRED')),
  ADD CONSTRAINT profiles_org_verification_status_check
    CHECK (org_verification_status IN ('UNVERIFIED', 'PENDING', 'VERIFIED'));

-- Inspect existing auth.users records without blindly marking unconfirmed/auto-confirmed emails verified
UPDATE public.profiles p
SET
  email_verified = CASE
    WHEN u.email_confirmed_at IS NOT NULL
      AND (
        u.confirmation_sent_at IS NOT NULL
        OR COALESCE(u.raw_app_meta_data->>'provider', 'email') <> 'email'
      )
    THEN true
    ELSE false
  END,
  email_verified_at = CASE
    WHEN u.email_confirmed_at IS NOT NULL
      AND (
        u.confirmation_sent_at IS NOT NULL
        OR COALESCE(u.raw_app_meta_data->>'provider', 'email') <> 'email'
      )
    THEN u.email_confirmed_at
    ELSE NULL
  END,
  verification_status = CASE
    WHEN u.email_confirmed_at IS NOT NULL
      AND (
        u.confirmation_sent_at IS NOT NULL
        OR COALESCE(u.raw_app_meta_data->>'provider', 'email') <> 'email'
      )
    THEN 'VERIFIED'
    WHEN u.email_confirmed_at IS NULL THEN 'PENDING'
    ELSE 'REVERIFICATION_REQUIRED'
  END
FROM auth.users u
WHERE u.id = p.id;

-- Ensure new signups always start unverified/pending
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  user_count bigint;
BEGIN
  SELECT count(*) INTO user_count FROM public.profiles;
  INSERT INTO public.profiles (
    id, email, full_name, role, membership_status,
    email_verified, email_verified_at, verification_status,
    org_domain_verified, org_verification_status
  )
  VALUES (
    NEW.id,
    COALESCE(NEW.email, ''),
    COALESCE(NEW.raw_user_meta_data->>'full_name', ''),
    CASE WHEN user_count = 0 THEN 'admin' ELSE 'customer' END,
    'FREE',
    false,
    NULL,
    'PENDING',
    false,
    'UNVERIFIED'
  )
  ON CONFLICT (id) DO NOTHING;
  RETURN NEW;
END;
$$;

-- Enforce column-level UPDATE grants (never allow client updates to verification/role/membership columns)
REVOKE UPDATE ON public.profiles FROM authenticated;
GRANT UPDATE (full_name, alert_email, email_alerts_enabled, updated_at)
  ON public.profiles TO authenticated;

-- ============================================================
-- 2. Verification helpers & admin/subscription guards
-- ============================================================
CREATE OR REPLACE FUNCTION public.is_email_verified()
RETURNS boolean
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
STABLE
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.profiles
    WHERE id = auth.uid() AND email_verified = true
  );
$$;

REVOKE EXECUTE ON FUNCTION public.is_email_verified() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.is_email_verified() TO authenticated;

CREATE OR REPLACE FUNCTION public.is_admin()
RETURNS boolean
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
STABLE
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.profiles
    WHERE id = auth.uid() AND role = 'admin' AND email_verified = true
  );
$$;

REVOKE EXECUTE ON FUNCTION public.is_admin() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.is_admin() TO authenticated;

CREATE OR REPLACE FUNCTION public.set_membership(
  p_profile_id uuid,
  p_status text,
  p_paid_until timestamptz
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_email_verified boolean;
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM public.profiles
    WHERE id = auth.uid() AND role = 'admin' AND email_verified = true
  ) THEN
    RAISE EXCEPTION 'Not authorized: verified admin role required';
  END IF;

  IF p_status NOT IN ('FREE', 'PAID', 'EXPIRED') THEN
    RAISE EXCEPTION 'Invalid membership status';
  END IF;

  SELECT email_verified INTO v_email_verified
  FROM public.profiles
  WHERE id = p_profile_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Profile not found';
  END IF;

  IF p_status = 'PAID' AND NOT COALESCE(v_email_verified, false) THEN
    RAISE EXCEPTION 'Cannot activate subscription before email verification';
  END IF;

  IF p_status = 'PAID' AND p_paid_until IS NULL THEN
    RAISE EXCEPTION 'PAID membership requires a paid_until date';
  END IF;

  UPDATE public.profiles
  SET membership_status = p_status,
      paid_until = p_paid_until,
      verified_by_admin = (p_status = 'PAID'),
      verified_at = CASE WHEN p_status = 'PAID' THEN now() ELSE NULL END,
      updated_at = now()
  WHERE id = p_profile_id;
END;
$$;

REVOKE EXECUTE ON FUNCTION public.set_membership(uuid, text, timestamptz) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.set_membership(uuid, text, timestamptz) TO authenticated;

-- Service-role-only helper to verify password for unconfirmed users during login
CREATE OR REPLACE FUNCTION public.verify_unconfirmed_user_password(
  p_email text,
  p_password text
)
RETURNS TABLE (
  user_id uuid,
  email text,
  email_confirmed_at timestamptz
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, auth, extensions
AS $$
  SELECT
    u.id AS user_id,
    u.email::text AS email,
    u.email_confirmed_at
  FROM auth.users u
  WHERE lower(u.email) = lower(trim(p_email))
    AND u.encrypted_password IS NOT NULL
    AND u.encrypted_password = crypt(p_password, u.encrypted_password)
  LIMIT 1;
$$;

REVOKE EXECUTE ON FUNCTION public.verify_unconfirmed_user_password(text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.verify_unconfirmed_user_password(text, text) TO service_role;

-- ============================================================
-- 3. Server-only OTP & rate-limit tables
-- ============================================================
CREATE TABLE IF NOT EXISTS public.email_verification_otps (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  email text NOT NULL,
  otp_hash text NOT NULL,
  salt text NOT NULL,
  expires_at timestamptz NOT NULL,
  attempts integer NOT NULL DEFAULT 0,
  max_attempts integer NOT NULL DEFAULT 5,
  consumed_at timestamptz,
  invalidated_at timestamptz,
  resend_available_at timestamptz NOT NULL,
  requested_ip_hash text,
  delivery_status text NOT NULL DEFAULT 'pending',
  delivery_error text,
  provider_message_id text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS email_verification_otps_user_created_idx
  ON public.email_verification_otps (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS email_verification_otps_email_created_idx
  ON public.email_verification_otps (lower(email), created_at DESC);

ALTER TABLE public.email_verification_otps ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.email_verification_otps FROM PUBLIC, anon, authenticated;
GRANT ALL ON public.email_verification_otps TO service_role;

CREATE TABLE IF NOT EXISTS public.otp_rate_limits (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  bucket_key text UNIQUE NOT NULL,
  window_started_at timestamptz NOT NULL DEFAULT now(),
  request_count integer NOT NULL DEFAULT 1,
  last_request_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.otp_rate_limits ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.otp_rate_limits FROM PUBLIC, anon, authenticated;
GRANT ALL ON public.otp_rate_limits TO service_role;

-- ============================================================
-- 4. Organization domain DNS TXT verification table
-- ============================================================
CREATE TABLE IF NOT EXISTS public.organization_domain_verifications (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  domain text NOT NULL,
  txt_host text NOT NULL,
  txt_record_value text NOT NULL,
  status text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'VERIFIED', 'FAILED', 'EXPIRED')),
  verified_at timestamptz,
  last_checked_at timestamptz,
  last_error text,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS org_domain_verifications_user_domain_uidx
  ON public.organization_domain_verifications (user_id, lower(domain));

ALTER TABLE public.organization_domain_verifications ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.organization_domain_verifications FROM PUBLIC, anon;
GRANT SELECT ON public.organization_domain_verifications TO authenticated;
GRANT ALL ON public.organization_domain_verifications TO service_role;

DROP POLICY IF EXISTS "org_domain_verifications_select_own" ON public.organization_domain_verifications;
CREATE POLICY "org_domain_verifications_select_own"
  ON public.organization_domain_verifications FOR SELECT
  TO authenticated
  USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

-- Allow retry_scheduled in email_alerts delivery_status constraint
ALTER TABLE public.email_alerts
  DROP CONSTRAINT IF EXISTS email_alerts_delivery_status_check;

ALTER TABLE public.email_alerts
  ADD CONSTRAINT email_alerts_delivery_status_check
  CHECK (delivery_status IN ('queued', 'accepted', 'delivered', 'bounced', 'failed', 'retry_scheduled', 'not_configured', 'disabled', 'pending'));

-- ============================================================
-- 5. Enforce is_email_verified() across protected RLS policies
-- ============================================================

-- Profiles: keep SELECT own so unverified users can see status; block profile alert updates until verified
DROP POLICY IF EXISTS "profiles_update_own" ON public.profiles;
CREATE POLICY "profiles_update_own" ON public.profiles FOR UPDATE
TO authenticated
USING (auth.uid() = id AND is_email_verified())
WITH CHECK (auth.uid() = id AND is_email_verified());

-- Domains
DROP POLICY IF EXISTS "domains_select_own" ON public.domains;
CREATE POLICY "domains_select_own" ON public.domains FOR SELECT
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

DROP POLICY IF EXISTS "domains_insert_own" ON public.domains;
CREATE POLICY "domains_insert_own" ON public.domains FOR INSERT
TO authenticated WITH CHECK ((user_id = auth.uid() AND is_email_verified()) OR (user_id IS NULL AND is_admin()));

DROP POLICY IF EXISTS "domains_update_own" ON public.domains;
CREATE POLICY "domains_update_own" ON public.domains FOR UPDATE
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin())
WITH CHECK ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

DROP POLICY IF EXISTS "domains_delete_own" ON public.domains;
CREATE POLICY "domains_delete_own" ON public.domains FOR DELETE
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

-- Checks
DROP POLICY IF EXISTS "checks_select_own" ON public.checks;
CREATE POLICY "checks_select_own" ON public.checks FOR SELECT
TO authenticated USING (
  is_admin() OR (
    is_email_verified() AND EXISTS (
      SELECT 1 FROM public.domains WHERE domains.id = checks.domain_id AND domains.user_id = auth.uid()
    )
  )
);

DROP POLICY IF EXISTS "checks_insert_own" ON public.checks;
CREATE POLICY "checks_insert_own" ON public.checks FOR INSERT
TO authenticated WITH CHECK (
  is_admin() OR (
    is_email_verified() AND EXISTS (
      SELECT 1 FROM public.domains WHERE domains.id = checks.domain_id AND domains.user_id = auth.uid()
    )
  )
);

DROP POLICY IF EXISTS "checks_update_own" ON public.checks;
CREATE POLICY "checks_update_own" ON public.checks FOR UPDATE
TO authenticated USING (
  is_admin() OR (
    is_email_verified() AND EXISTS (
      SELECT 1 FROM public.domains WHERE domains.id = checks.domain_id AND domains.user_id = auth.uid()
    )
  )
) WITH CHECK (
  is_admin() OR (
    is_email_verified() AND EXISTS (
      SELECT 1 FROM public.domains WHERE domains.id = checks.domain_id AND domains.user_id = auth.uid()
    )
  )
);

DROP POLICY IF EXISTS "checks_delete_own" ON public.checks;
CREATE POLICY "checks_delete_own" ON public.checks FOR DELETE
TO authenticated USING (
  is_admin() OR (
    is_email_verified() AND EXISTS (
      SELECT 1 FROM public.domains WHERE domains.id = checks.domain_id AND domains.user_id = auth.uid()
    )
  )
);

-- Domain intel
DROP POLICY IF EXISTS "domain_intel_select_own" ON public.domain_intel;
CREATE POLICY "domain_intel_select_own" ON public.domain_intel FOR SELECT
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

DROP POLICY IF EXISTS "domain_intel_insert_own" ON public.domain_intel;
CREATE POLICY "domain_intel_insert_own" ON public.domain_intel FOR INSERT
TO authenticated WITH CHECK ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

DROP POLICY IF EXISTS "domain_intel_update_own" ON public.domain_intel;
CREATE POLICY "domain_intel_update_own" ON public.domain_intel FOR UPDATE
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin())
WITH CHECK ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

DROP POLICY IF EXISTS "domain_intel_delete_own" ON public.domain_intel;
CREATE POLICY "domain_intel_delete_own" ON public.domain_intel FOR DELETE
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

-- Brand abuse alerts & CVE findings & CVE scan runs
DROP POLICY IF EXISTS "brand_abuse_alerts_select_own" ON public.brand_abuse_alerts;
CREATE POLICY "brand_abuse_alerts_select_own" ON public.brand_abuse_alerts FOR SELECT
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

DROP POLICY IF EXISTS "cve_findings_select_own" ON public.cve_findings;
CREATE POLICY "cve_findings_select_own" ON public.cve_findings FOR SELECT
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

DROP POLICY IF EXISTS "cve_scan_runs_select_own" ON public.cve_scan_runs;
CREATE POLICY "cve_scan_runs_select_own" ON public.cve_scan_runs FOR SELECT
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

-- Brand watch tables
DROP POLICY IF EXISTS "brand_keywords_select_own" ON public.brand_keywords;
CREATE POLICY "brand_keywords_select_own" ON public.brand_keywords FOR SELECT
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

DROP POLICY IF EXISTS "brand_keywords_insert_own" ON public.brand_keywords;
CREATE POLICY "brand_keywords_insert_own" ON public.brand_keywords FOR INSERT
TO authenticated WITH CHECK (auth.uid() = user_id AND is_email_verified());

DROP POLICY IF EXISTS "brand_keywords_update_own" ON public.brand_keywords;
CREATE POLICY "brand_keywords_update_own" ON public.brand_keywords FOR UPDATE
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin())
WITH CHECK ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

DROP POLICY IF EXISTS "brand_keywords_delete_own" ON public.brand_keywords;
CREATE POLICY "brand_keywords_delete_own" ON public.brand_keywords FOR DELETE
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

DROP POLICY IF EXISTS "brand_watch_runs_select_own" ON public.brand_watch_runs;
CREATE POLICY "brand_watch_runs_select_own" ON public.brand_watch_runs FOR SELECT
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

DROP POLICY IF EXISTS "brand_watch_domains_select_own" ON public.brand_watch_domains;
CREATE POLICY "brand_watch_domains_select_own" ON public.brand_watch_domains FOR SELECT
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

DROP POLICY IF EXISTS "brand_watch_domains_update_own" ON public.brand_watch_domains;
CREATE POLICY "brand_watch_domains_update_own" ON public.brand_watch_domains FOR UPDATE
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin())
WITH CHECK ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

-- Incidents, transitions, events, email alerts, storage
DROP POLICY IF EXISTS "monitoring_incidents_select_own" ON public.monitoring_incidents;
CREATE POLICY "monitoring_incidents_select_own" ON public.monitoring_incidents FOR SELECT
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

DROP POLICY IF EXISTS "domain_status_transitions_select_own" ON public.domain_status_transitions;
CREATE POLICY "domain_status_transitions_select_own" ON public.domain_status_transitions FOR SELECT
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

DROP POLICY IF EXISTS "incident_events_select_own" ON public.incident_events;
CREATE POLICY "incident_events_select_own" ON public.incident_events FOR SELECT
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

DROP POLICY IF EXISTS "incident_events_insert_own" ON public.incident_events;
CREATE POLICY "incident_events_insert_own" ON public.incident_events FOR INSERT
TO authenticated WITH CHECK (auth.uid() = user_id AND is_email_verified());

DROP POLICY IF EXISTS "email_alerts_select_own" ON public.email_alerts;
CREATE POLICY "email_alerts_select_own" ON public.email_alerts FOR SELECT
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

DROP POLICY IF EXISTS "email_alerts_insert_own" ON public.email_alerts;
CREATE POLICY "email_alerts_insert_own" ON public.email_alerts FOR INSERT
TO authenticated WITH CHECK (auth.uid() = user_id AND is_email_verified());

DROP POLICY IF EXISTS "incident_screenshots_select_own" ON storage.objects;
CREATE POLICY "incident_screenshots_select_own" ON storage.objects FOR SELECT
TO authenticated USING (
  bucket_id = 'incident-screenshots'
  AND (
    ((storage.foldername(name))[1] = auth.uid()::text AND is_email_verified())
    OR is_admin()
  )
);

-- Support tickets & messages
DROP POLICY IF EXISTS "tickets_select_own" ON public.support_tickets;
CREATE POLICY "tickets_select_own" ON public.support_tickets FOR SELECT
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

DROP POLICY IF EXISTS "tickets_insert_own" ON public.support_tickets;
CREATE POLICY "tickets_insert_own" ON public.support_tickets FOR INSERT
TO authenticated WITH CHECK (auth.uid() = user_id AND is_email_verified());

DROP POLICY IF EXISTS "tickets_update_own" ON public.support_tickets;
CREATE POLICY "tickets_update_own" ON public.support_tickets FOR UPDATE
TO authenticated USING ((auth.uid() = user_id AND is_email_verified()) OR is_admin())
WITH CHECK ((auth.uid() = user_id AND is_email_verified()) OR is_admin());

DROP POLICY IF EXISTS "ticket_messages_select" ON public.ticket_messages;
CREATE POLICY "ticket_messages_select" ON public.ticket_messages FOR SELECT
TO authenticated USING (
  is_admin() OR (
    is_email_verified() AND EXISTS (
      SELECT 1 FROM public.support_tickets t
      WHERE t.id = ticket_messages.ticket_id AND t.user_id = auth.uid()
    )
  )
);

DROP POLICY IF EXISTS "ticket_messages_insert" ON public.ticket_messages;
CREATE POLICY "ticket_messages_insert" ON public.ticket_messages FOR INSERT
TO authenticated WITH CHECK (
  (auth.uid() = user_id AND is_email_verified()) AND (
    is_admin() OR EXISTS (
      SELECT 1 FROM public.support_tickets t
      WHERE t.id = ticket_messages.ticket_id AND t.user_id = auth.uid()
    )
  )
);
