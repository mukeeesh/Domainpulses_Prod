/*
# Expired Account OTP Re-verification & 24-Hour Auto-Delete

1. Columns on `public.profiles` (admin/server-controlled only; no client UPDATE grant)
- `expired_marked_at timestamptz`
- `expired_reverify_deadline_at timestamptz`

2. Behavior
- When a non-admin account is marked `EXPIRED` via `set_membership` or
  `admin_bulk_update_user_permissions`:
  - `expired_marked_at = now()`
  - `expired_reverify_deadline_at = now() + interval '24 hours'`
  - `email_verified = false`
  - `verification_status = 'REVERIFICATION_REQUIRED'`
  - Administrator accounts (`role = 'admin'`) are NEVER queued for auto-deletion.
- When a user successfully verifies their email via OTP (`email_verified` flips
  from `false` to `true`), `trg_clear_expired_deadline_on_verify` immediately
  clears `expired_marked_at` and `expired_reverify_deadline_at`, cancelling
  auto-deletion atomically.
- Pre-existing `EXPIRED` accounts are NOT silently backfilled for deletion;
  instead, `start_expired_reverification_window()` starts their 24-hour window
  when they log in and see the verification popup.
- `list_expired_unverified_users_due()` (service_role only) returns due accounts
  for the `cleanup-expired-users` Edge Function.

3. Scheduling note (run once in Supabase Dashboard SQL Editor after deploying
   the `cleanup-expired-users` Edge Function and setting `CLEANUP_CRON_SECRET`):
   SELECT cron.schedule(
     'cleanup-expired-unverified-users',
     '0 * * * *',
     $$
     SELECT net.http_post(
       url := 'https://<PROJECT_REF>.supabase.co/functions/v1/cleanup-expired-users',
       headers := jsonb_build_object(
         'Content-Type', 'application/json',
         'X-Cron-Secret', current_setting('app.settings.cleanup_cron_secret', true)
       ),
       body := '{}'::jsonb
     );
     $$
   );
*/

-- ============================================================
-- 1. Columns & index on public.profiles
-- ============================================================
ALTER TABLE public.profiles
  ADD COLUMN IF NOT EXISTS expired_marked_at timestamptz,
  ADD COLUMN IF NOT EXISTS expired_reverify_deadline_at timestamptz;

CREATE INDEX IF NOT EXISTS profiles_expired_reverify_deadline_idx
  ON public.profiles (expired_reverify_deadline_at)
  WHERE membership_status = 'EXPIRED'
    AND email_verified = false
    AND expired_reverify_deadline_at IS NOT NULL;

-- Reaffirm strict column-level UPDATE grants
REVOKE UPDATE ON public.profiles FROM authenticated;
GRANT UPDATE (full_name, alert_email, email_alerts_enabled, updated_at)
  ON public.profiles TO authenticated;

-- ============================================================
-- 2. Cancel 24h auto-delete automatically once OTP verification succeeds
-- ============================================================
CREATE OR REPLACE FUNCTION public.clear_expired_deadline_on_verify()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF NEW.email_verified = true AND COALESCE(OLD.email_verified, false) = false THEN
    NEW.expired_marked_at := NULL;
    NEW.expired_reverify_deadline_at := NULL;
  END IF;
  RETURN NEW;
END;
$$;

REVOKE EXECUTE ON FUNCTION public.clear_expired_deadline_on_verify() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS trg_clear_expired_deadline_on_verify ON public.profiles;
CREATE TRIGGER trg_clear_expired_deadline_on_verify
  BEFORE UPDATE OF email_verified ON public.profiles
  FOR EACH ROW
  EXECUTE FUNCTION public.clear_expired_deadline_on_verify();

-- ============================================================
-- 3. Update set_membership to trigger 24h OTP re-verification on EXPIRED
-- ============================================================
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
  v_role text;
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM public.profiles
    WHERE id = auth.uid() AND role = 'admin' AND email_verified = true
  ) THEN
    RAISE EXCEPTION 'Not authorized: verified admin role required'
      USING ERRCODE = '42501';
  END IF;

  IF p_status NOT IN ('FREE', 'PAID', 'EXPIRED') THEN
    RAISE EXCEPTION 'Invalid membership status';
  END IF;

  SELECT email_verified, role
    INTO v_email_verified, v_role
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
      email_verified = CASE
        WHEN p_status = 'EXPIRED' AND v_role <> 'admin' THEN false
        ELSE email_verified
      END,
      verification_status = CASE
        WHEN p_status = 'EXPIRED' AND v_role <> 'admin' THEN 'REVERIFICATION_REQUIRED'
        ELSE verification_status
      END,
      expired_marked_at = CASE
        WHEN p_status = 'EXPIRED' AND v_role <> 'admin' THEN now()
        ELSE NULL
      END,
      expired_reverify_deadline_at = CASE
        WHEN p_status = 'EXPIRED' AND v_role <> 'admin' THEN now() + interval '24 hours'
        ELSE NULL
      END,
      updated_at = now()
  WHERE id = p_profile_id;
END;
$$;

REVOKE EXECUTE ON FUNCTION public.set_membership(uuid, text, timestamptz) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.set_membership(uuid, text, timestamptz) TO authenticated;

-- ============================================================
-- 4. Update bulk permissions RPC to also set 24h window when setting EXPIRED
-- ============================================================
CREATE OR REPLACE FUNCTION public.admin_bulk_update_user_permissions(
  p_user_ids uuid[],
  p_set_role text DEFAULT NULL,
  p_set_membership text DEFAULT NULL,
  p_paid_until timestamptz DEFAULT NULL,
  p_set_domain_limit boolean DEFAULT false,
  p_domain_limit_override integer DEFAULT NULL,
  p_can_bulk_import boolean DEFAULT NULL,
  p_can_cve_scan boolean DEFAULT NULL,
  p_can_export_reports boolean DEFAULT NULL,
  p_can_brand_watch boolean DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_admin_email text;
  v_uid uuid;
  v_target record;
  v_distinct_ids uuid[];
  v_updated_ids uuid[] := ARRAY[]::uuid[];
  v_skipped jsonb := '[]'::jsonb;
  v_admin_count integer;
  v_effective_paid_until timestamptz;
  v_effective_role text;
  v_changes jsonb;
  v_skip_reason text;
BEGIN
  IF NOT public.is_admin() THEN
    RAISE EXCEPTION 'Not authorized: verified admin role required'
      USING ERRCODE = '42501';
  END IF;

  IF p_user_ids IS NULL OR array_length(p_user_ids, 1) IS NULL THEN
    RAISE EXCEPTION 'Select at least one user to update.';
  END IF;

  SELECT COALESCE(array_agg(DISTINCT id), ARRAY[]::uuid[])
    INTO v_distinct_ids
  FROM unnest(p_user_ids) AS id
  WHERE id IS NOT NULL;

  IF array_length(v_distinct_ids, 1) IS NULL THEN
    RAISE EXCEPTION 'Select at least one valid user ID.';
  END IF;

  IF array_length(v_distinct_ids, 1) > 200 THEN
    RAISE EXCEPTION 'Cannot update more than 200 users in a single request.';
  END IF;

  IF p_set_role IS NOT NULL AND p_set_role NOT IN ('admin', 'customer') THEN
    RAISE EXCEPTION 'Invalid role. Must be admin or customer.';
  END IF;

  IF p_set_membership IS NOT NULL AND p_set_membership NOT IN ('FREE', 'PAID', 'EXPIRED') THEN
    RAISE EXCEPTION 'Invalid membership status. Must be FREE, PAID, or EXPIRED.';
  END IF;

  IF p_set_domain_limit AND p_domain_limit_override IS NOT NULL AND (p_domain_limit_override < 1 OR p_domain_limit_override > 500) THEN
    RAISE EXCEPTION 'Domain limit override must be between 1 and 500 (or NULL for default 5).';
  END IF;

  IF p_set_role IS NULL
    AND p_set_membership IS NULL
    AND NOT COALESCE(p_set_domain_limit, false)
    AND p_can_bulk_import IS NULL
    AND p_can_cve_scan IS NULL
    AND p_can_export_reports IS NULL
    AND p_can_brand_watch IS NULL
  THEN
    RAISE EXCEPTION 'Choose at least one permission or role change to apply.';
  END IF;

  SELECT email INTO v_admin_email
  FROM public.profiles
  WHERE id = auth.uid();

  SELECT count(*)::int INTO v_admin_count
  FROM public.profiles
  WHERE role = 'admin';

  v_effective_paid_until := COALESCE(p_paid_until, now() + interval '1 year');

  FOREACH v_uid IN ARRAY v_distinct_ids
  LOOP
    SELECT * INTO v_target
    FROM public.profiles
    WHERE id = v_uid
    FOR UPDATE;

    IF NOT FOUND THEN
      v_skipped := v_skipped || jsonb_build_array(
        jsonb_build_object('user_id', v_uid, 'email', NULL, 'reason', 'User profile not found.')
      );
      CONTINUE;
    END IF;

    v_skip_reason := NULL;

    IF p_set_role = 'customer' AND v_uid = auth.uid() THEN
      v_skip_reason := 'Cannot demote your own active administrator account.';
    ELSIF p_set_role = 'customer' AND v_target.role = 'admin' AND v_admin_count <= 1 THEN
      v_skip_reason := 'Cannot demote the last active administrator.';
    ELSIF p_set_membership = 'PAID' AND NOT COALESCE(v_target.email_verified, false) THEN
      v_skip_reason := 'Cannot activate PAID subscription before email verification.';
    END IF;

    IF v_skip_reason IS NOT NULL THEN
      v_skipped := v_skipped || jsonb_build_array(
        jsonb_build_object('user_id', v_uid, 'email', v_target.email, 'reason', v_skip_reason)
      );
      CONTINUE;
    END IF;

    IF p_set_role = 'customer' AND v_target.role = 'admin' THEN
      v_admin_count := v_admin_count - 1;
    ELSIF p_set_role = 'admin' AND v_target.role <> 'admin' THEN
      v_admin_count := v_admin_count + 1;
    END IF;

    v_effective_role := COALESCE(p_set_role, v_target.role);

    UPDATE public.profiles
    SET
      role = v_effective_role,
      membership_status = COALESCE(p_set_membership, membership_status),
      paid_until = CASE
        WHEN p_set_membership = 'PAID' THEN v_effective_paid_until
        ELSE paid_until
      END,
      verified_by_admin = CASE
        WHEN p_set_membership = 'PAID' THEN true
        WHEN p_set_membership IN ('FREE', 'EXPIRED') THEN false
        ELSE verified_by_admin
      END,
      verified_at = CASE
        WHEN p_set_membership = 'PAID' THEN now()
        WHEN p_set_membership IN ('FREE', 'EXPIRED') THEN NULL
        ELSE verified_at
      END,
      email_verified = CASE
        WHEN p_set_membership = 'EXPIRED' AND v_effective_role <> 'admin' THEN false
        ELSE email_verified
      END,
      verification_status = CASE
        WHEN p_set_membership = 'EXPIRED' AND v_effective_role <> 'admin' THEN 'REVERIFICATION_REQUIRED'
        ELSE verification_status
      END,
      expired_marked_at = CASE
        WHEN p_set_membership = 'EXPIRED' AND v_effective_role <> 'admin' THEN now()
        WHEN p_set_membership IN ('FREE', 'PAID') THEN NULL
        ELSE expired_marked_at
      END,
      expired_reverify_deadline_at = CASE
        WHEN p_set_membership = 'EXPIRED' AND v_effective_role <> 'admin' THEN now() + interval '24 hours'
        WHEN p_set_membership IN ('FREE', 'PAID') THEN NULL
        ELSE expired_reverify_deadline_at
      END,
      domain_limit_override = CASE
        WHEN COALESCE(p_set_domain_limit, false) THEN p_domain_limit_override
        ELSE domain_limit_override
      END,
      can_bulk_import = COALESCE(p_can_bulk_import, can_bulk_import),
      can_cve_scan = COALESCE(p_can_cve_scan, can_cve_scan),
      can_export_reports = COALESCE(p_can_export_reports, can_export_reports),
      can_brand_watch = COALESCE(p_can_brand_watch, can_brand_watch),
      updated_at = now()
    WHERE id = v_uid;

    v_changes := jsonb_strip_nulls(
      jsonb_build_object(
        'role', p_set_role,
        'membership_status', p_set_membership,
        'paid_until', CASE WHEN p_set_membership = 'PAID' THEN v_effective_paid_until ELSE NULL END,
        'expired_reverification_required', CASE WHEN p_set_membership = 'EXPIRED' AND v_effective_role <> 'admin' THEN true ELSE NULL END,
        'domain_limit_override', CASE WHEN COALESCE(p_set_domain_limit, false) THEN to_jsonb(COALESCE(p_domain_limit_override::text, 'default (5)')) ELSE NULL END,
        'can_bulk_import', p_can_bulk_import,
        'can_cve_scan', p_can_cve_scan,
        'can_export_reports', p_can_export_reports,
        'can_brand_watch', p_can_brand_watch
      )
    );

    INSERT INTO public.admin_audit_logs (
      admin_id,
      admin_email,
      action,
      target_user_id,
      target_email,
      details
    )
    VALUES (
      auth.uid(),
      v_admin_email,
      'admin_permissions_updated',
      v_uid,
      v_target.email,
      jsonb_build_object('batch_size', array_length(v_distinct_ids, 1), 'changes', v_changes)
    );

    v_updated_ids := array_append(v_updated_ids, v_uid);
  END LOOP;

  RETURN jsonb_build_object(
    'updated_count', COALESCE(array_length(v_updated_ids, 1), 0),
    'skipped_count', jsonb_array_length(v_skipped),
    'updated_user_ids', to_jsonb(v_updated_ids),
    'skipped', v_skipped
  );
END;
$$;

REVOKE EXECUTE ON FUNCTION public.admin_bulk_update_user_permissions(
  uuid[], text, text, timestamptz, boolean, integer, boolean, boolean, boolean, boolean
) FROM PUBLIC, anon;

GRANT EXECUTE ON FUNCTION public.admin_bulk_update_user_permissions(
  uuid[], text, text, timestamptz, boolean, integer, boolean, boolean, boolean, boolean
) TO authenticated;

-- ============================================================
-- 5. Start 24h OTP window when a pre-existing EXPIRED user logs in
-- ============================================================
CREATE OR REPLACE FUNCTION public.start_expired_reverification_window()
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_row record;
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'Authentication required.'
      USING ERRCODE = '42501';
  END IF;

  SELECT id, role, membership_status, email_verified, expired_marked_at, expired_reverify_deadline_at
    INTO v_row
  FROM public.profiles
  WHERE id = auth.uid()
  FOR UPDATE;

  IF NOT FOUND OR v_row.role = 'admin' OR v_row.membership_status <> 'EXPIRED' THEN
    RETURN jsonb_build_object('required', false);
  END IF;

  IF v_row.expired_reverify_deadline_at IS NULL THEN
    UPDATE public.profiles
    SET
      email_verified = false,
      verification_status = 'REVERIFICATION_REQUIRED',
      expired_marked_at = now(),
      expired_reverify_deadline_at = now() + interval '24 hours',
      updated_at = now()
    WHERE id = auth.uid()
    RETURNING expired_marked_at, expired_reverify_deadline_at
    INTO v_row;
  END IF;

  RETURN jsonb_build_object(
    'required', NOT COALESCE(v_row.email_verified, false),
    'expired_marked_at', v_row.expired_marked_at,
    'expired_reverify_deadline_at', v_row.expired_reverify_deadline_at
  );
END;
$$;

REVOKE EXECUTE ON FUNCTION public.start_expired_reverification_window() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.start_expired_reverification_window() TO authenticated;

-- ============================================================
-- 6. Service-role-only lookup of expired accounts past 24h deadline
-- ============================================================
CREATE OR REPLACE FUNCTION public.list_expired_unverified_users_due()
RETURNS TABLE (
  id uuid,
  email text,
  full_name text,
  expired_marked_at timestamptz,
  expired_reverify_deadline_at timestamptz
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
STABLE
AS $$
  SELECT
    p.id,
    p.email,
    p.full_name,
    p.expired_marked_at,
    p.expired_reverify_deadline_at
  FROM public.profiles p
  WHERE p.role <> 'admin'
    AND p.membership_status = 'EXPIRED'
    AND COALESCE(p.email_verified, false) = false
    AND p.expired_reverify_deadline_at IS NOT NULL
    AND p.expired_reverify_deadline_at <= now()
  ORDER BY p.expired_reverify_deadline_at ASC
  LIMIT 100;
$$;

REVOKE EXECUTE ON FUNCTION public.list_expired_unverified_users_due() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.list_expired_unverified_users_due() TO service_role;
