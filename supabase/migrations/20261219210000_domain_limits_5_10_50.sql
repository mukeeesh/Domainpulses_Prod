/*
# Domain Limits: No Account / Unverified / Expired = 5, Verified Free = 10, Active Paid = 50

1. `public.enforce_max_domains_per_user()` trigger on `public.domains`:
   - Missing owner / unauthenticated: blocked with 5-domain pre-signup guidance.
   - Expired accounts (`EXPIRED` or `PAID` with missing/past `paid_until`): ALWAYS **5 domains** (ignores stale overrides).
   - Unverified `FREE` accounts (`email_verified IS NOT TRUE`): `COALESCE(domain_limit_override, 5)`.
   - Verified `FREE` accounts (`email_verified = true`): `COALESCE(domain_limit_override, 10)`.
   - Confirmed active `PAID` accounts (`membership_status = 'PAID' AND verified_by_admin = true AND paid_until > now()`):
     `COALESCE(domain_limit_override, 50)`.

2. `public.reset_domain_limit_on_expiry()` trigger on `public.profiles`:
   - Automatically clears `domain_limit_override = NULL` on expiry, past `paid_until`, or downgrade to `FREE`.

3. `public.admin_bulk_update_user_permissions(...)`:
   - Clears `domain_limit_override = NULL` when switching to `FREE` or `EXPIRED` and logs clear tier-default wording (`5 / 10 / 50`).
*/

CREATE OR REPLACE FUNCTION public.enforce_max_domains_per_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_unverified_or_expired_limit constant integer := 5;
  v_verified_free_limit constant integer := 10;
  v_paid_limit constant integer := 50;
  v_limit integer;
  v_override integer;
  v_membership text;
  v_verified_by_admin boolean;
  v_email_verified boolean;
  v_paid_until timestamptz;
  v_is_active_paid boolean;
  v_is_expired boolean;
  v_owner_id uuid;
  v_current_count integer;
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.user_id IS NOT DISTINCT FROM OLD.user_id THEN
    RETURN NEW;
  END IF;

  v_owner_id := COALESCE(NEW.user_id, auth.uid());
  IF v_owner_id IS NULL THEN
    RAISE EXCEPTION 'Monitoring Limit Reached: no account / unverified free users are limited to 5 domains. Create and verify an account for 10 domains (Paid: 50).'
      USING ERRCODE = 'P0001',
            DETAIL = 'DOMAIN_LIMIT_REACHED';
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended(v_owner_id::text, 0));

  -- Preserve duplicate-domain error semantics (23505) when re-submitting an existing domain.
  IF TG_OP = 'INSERT' AND EXISTS (
    SELECT 1
    FROM public.domains d
    WHERE d.user_id = v_owner_id
      AND lower(d.name) = lower(NEW.name)
  ) THEN
    RETURN NEW;
  END IF;

  SELECT p.domain_limit_override,
         p.membership_status::text,
         p.verified_by_admin,
         p.email_verified,
         p.paid_until
    INTO v_override,
         v_membership,
         v_verified_by_admin,
         v_email_verified,
         v_paid_until
  FROM public.profiles p
  WHERE p.id = v_owner_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Monitoring Limit Reached: no account / unverified free users are limited to 5 domains. Create and verify an account for 10 domains (Paid: 50).'
      USING ERRCODE = 'P0001',
            DETAIL = 'DOMAIN_LIMIT_REACHED';
  END IF;

  v_is_expired := (
    v_membership = 'EXPIRED'
    OR (v_membership = 'PAID' AND (v_paid_until IS NULL OR v_paid_until <= now()))
  );

  v_is_active_paid := (
    v_membership = 'PAID'
    AND COALESCE(v_verified_by_admin, false) = true
    AND v_paid_until IS NOT NULL
    AND v_paid_until > now()
  );

  IF v_is_expired THEN
    -- Expired accounts strictly reset to 5 (ignore stale overrides)
    v_limit := v_unverified_or_expired_limit;
  ELSIF v_is_active_paid THEN
    v_limit := COALESCE(v_override, v_paid_limit);
  ELSIF COALESCE(v_email_verified, false) = true THEN
    v_limit := COALESCE(v_override, v_verified_free_limit);
  ELSE
    v_limit := COALESCE(v_override, v_unverified_or_expired_limit);
  END IF;

  SELECT count(*)::int
    INTO v_current_count
  FROM public.domains d
  WHERE d.user_id = v_owner_id;

  IF v_current_count >= v_limit THEN
    RAISE EXCEPTION 'Monitoring Limit Reached: maximum of % monitored domains per user.', v_limit
      USING ERRCODE = 'P0001',
            DETAIL = 'DOMAIN_LIMIT_REACHED',
            HINT = 'Tier limits: 5 (no account / unverified / expired), 10 (verified free account), 50 (active Paid).';
  END IF;

  RETURN NEW;
END;
$$;

REVOKE EXECUTE ON FUNCTION public.enforce_max_domains_per_user() FROM PUBLIC, anon, authenticated;

-- Update bulk permissions RPC wording to reflect 5 / 10 / 50 tiers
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
    RAISE EXCEPTION 'Domain limit override must be between 1 and 500 (or NULL for tier default: 5 / 10 / 50).';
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
    SELECT *
      INTO v_target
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

    UPDATE public.profiles
    SET
      role = COALESCE(p_set_role, role),
      membership_status = COALESCE(p_set_membership, membership_status),
      paid_until = CASE
        WHEN p_set_membership = 'PAID' THEN v_effective_paid_until
        WHEN p_set_membership IN ('FREE', 'EXPIRED') THEN paid_until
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
      domain_limit_override = CASE
        WHEN COALESCE(p_set_domain_limit, false) THEN p_domain_limit_override
        WHEN p_set_membership IN ('FREE', 'EXPIRED') THEN NULL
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
        'domain_limit_override', CASE
          WHEN COALESCE(p_set_domain_limit, false) THEN to_jsonb(COALESCE(p_domain_limit_override::text, 'tier default (5 / 10 / 50)'))
          WHEN p_set_membership IN ('FREE', 'EXPIRED') THEN to_jsonb('reset to tier default (5 / 10)'::text)
          ELSE NULL
        END,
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
