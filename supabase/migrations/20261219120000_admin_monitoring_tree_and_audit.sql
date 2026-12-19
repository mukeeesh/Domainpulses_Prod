/*
# Admin-only hierarchical monitoring tree, user overview RPCs & audit logging

1. Purpose
- Provides backend-authorized, paginated, lazy-loading RPCs for the Admin-only
  hierarchical user/domain monitoring tree and the Admin User Information Page.
- Provides a server-side helper confirming active paid subscription status
  (`membership_status = 'PAID' AND verified_by_admin = true AND paid_until > now()`).
- Records sensitive admin inspection events in the existing `public.admin_audit_logs`
  table without granting clients direct INSERT access.

2. Security
- Every RPC executes with `SECURITY DEFINER`, fixed `search_path = public`, and
  explicitly rejects any caller where `public.is_admin()` is not true
  (`role = 'admin' AND email_verified = true`) with SQLSTATE `42501`.
- EXECUTE is revoked from `PUBLIC` and `anon`, and granted only to `authenticated`.
- Never returns `auth.users` secrets, OTP hashes, or raw `custom_headers` values.
- Uses existing `profiles`, `domains`, `checks`, `domain_intel`,
  `monitoring_incidents`, `email_alerts`, `organization_domain_verifications`,
  and `admin_audit_logs` tables (no duplicate tables created).
*/

-- ============================================================
-- 1. Helpful indexes for admin tree search & lazy loading
-- ============================================================
CREATE INDEX IF NOT EXISTS profiles_email_lower_idx
  ON public.profiles (lower(email));

CREATE INDEX IF NOT EXISTS domains_user_name_lower_idx
  ON public.domains (user_id, lower(name));

CREATE INDEX IF NOT EXISTS email_alerts_domain_created_idx
  ON public.email_alerts (domain_id, created_at DESC);

-- ============================================================
-- 2. Backend-verified active paid subscription check
-- ============================================================
CREATE OR REPLACE FUNCTION public.is_profile_active_paid(
  p_status text,
  p_verified_by_admin boolean,
  p_paid_until timestamptz
)
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
  SELECT
    p_status = 'PAID'
    AND COALESCE(p_verified_by_admin, false) = true
    AND p_paid_until IS NOT NULL
    AND p_paid_until > now();
$$;

REVOKE EXECUTE ON FUNCTION public.is_profile_active_paid(text, boolean, timestamptz) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.is_profile_active_paid(text, boolean, timestamptz) TO authenticated;

-- ============================================================
-- 3. Admin audit access logger (no client INSERT on admin_audit_logs)
-- ============================================================
CREATE OR REPLACE FUNCTION public.admin_log_access(
  p_action text,
  p_target_user_id uuid DEFAULT NULL,
  p_details jsonb DEFAULT NULL
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_admin_email text;
  v_target_email text;
BEGIN
  IF NOT public.is_admin() THEN
    RAISE EXCEPTION 'Not authorized: verified admin role required'
      USING ERRCODE = '42501';
  END IF;

  IF p_action NOT IN (
    'admin_viewed_monitoring_tree',
    'admin_viewed_user_detail',
    'admin_viewed_domain_detail'
  ) THEN
    RAISE EXCEPTION 'Invalid admin audit action';
  END IF;

  SELECT email INTO v_admin_email
  FROM public.profiles
  WHERE id = auth.uid();

  IF p_target_user_id IS NOT NULL THEN
    SELECT email INTO v_target_email
    FROM public.profiles
    WHERE id = p_target_user_id;
  END IF;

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
    p_action,
    p_target_user_id,
    v_target_email,
    p_details
  );
END;
$$;

REVOKE EXECUTE ON FUNCTION public.admin_log_access(text, uuid, jsonb) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.admin_log_access(text, uuid, jsonb) TO authenticated;

-- ============================================================
-- 4. Paginated admin tree: users + aggregated domain summaries
-- ============================================================
CREATE OR REPLACE FUNCTION public.admin_list_monitoring_users(
  p_search text DEFAULT NULL,
  p_subscription text DEFAULT 'all',
  p_domain_status text DEFAULT 'all',
  p_monitoring_status text DEFAULT 'all',
  p_page integer DEFAULT 1,
  p_page_size integer DEFAULT 20
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_page integer := GREATEST(COALESCE(p_page, 1), 1);
  v_page_size integer := LEAST(GREATEST(COALESCE(p_page_size, 20), 1), 100);
  v_offset integer := (v_page - 1) * v_page_size;
  v_search text := NULLIF(lower(trim(COALESCE(p_search, ''))), '');
  v_sub text := lower(COALESCE(p_subscription, 'all'));
  v_dom_status text := lower(COALESCE(p_domain_status, 'all'));
  v_mon_status text := lower(COALESCE(p_monitoring_status, 'all'));
  v_result jsonb;
BEGIN
  IF NOT public.is_admin() THEN
    RAISE EXCEPTION 'Not authorized: verified admin role required'
      USING ERRCODE = '42501';
  END IF;

  WITH domain_enriched AS (
    SELECT
      d.id,
      d.user_id,
      d.name,
      d.enabled,
      d.last_status,
      d.last_status_code,
      d.transport_availability,
      d.health_status,
      d.last_checked_at,
      d.ssl_expires_at,
      di.ssl_info,
      (
        COALESCE(d.transport_availability = 'REACHABLE', false)
        OR (d.last_status_code BETWEEN 200 AND 599)
        OR (d.transport_availability IS NULL AND d.last_status = 'up')
      ) AS is_online,
      (
        NOT (
          COALESCE(d.transport_availability = 'REACHABLE', false)
          OR (d.last_status_code BETWEEN 200 AND 599)
          OR (d.transport_availability IS NULL AND d.last_status = 'up')
        )
        AND (d.transport_availability = 'UNREACHABLE' OR d.last_status = 'down')
      ) AS is_offline,
      (
        (d.last_status_code BETWEEN 300 AND 499)
        OR COALESCE(d.health_status IN ('RESTRICTED', 'DEGRADED'), false)
        OR COALESCE(d.is_parked, false)
      ) AS is_warning,
      EXISTS (
        SELECT 1
        FROM public.monitoring_incidents mi
        WHERE mi.domain_id = d.id AND mi.status = 'OPEN'
      ) AS has_open_incident,
      CASE
        WHEN COALESCE((di.ssl_info->>'expired')::boolean, false)
          OR upper(COALESCE(di.ssl_info->>'status', '')) = 'EXPIRED'
          OR (d.ssl_expires_at IS NOT NULL AND d.ssl_expires_at < now())
          THEN 'expired'
        WHEN upper(COALESCE(di.ssl_info->>'status', '')) = 'ERROR'
          THEN 'failed'
        WHEN d.ssl_expires_at IS NOT NULL AND d.ssl_expires_at < (now() + interval '14 days')
          THEN 'expiring'
        WHEN d.ssl_expires_at IS NOT NULL OR COALESCE((di.ssl_info->>'found')::boolean, false)
          THEN 'active'
        WHEN upper(COALESCE(di.ssl_info->>'status', '')) = 'UNAVAILABLE'
          THEN 'missing'
        ELSE 'pending'
      END AS ssl_bucket
    FROM public.domains d
    LEFT JOIN public.domain_intel di ON di.domain_id = d.id
    WHERE d.user_id IS NOT NULL
  ),
  per_user_stats AS (
    SELECT
      de.user_id,
      count(*)::int AS total_domains,
      count(*) FILTER (WHERE de.is_online)::int AS online_domains,
      count(*) FILTER (WHERE de.is_offline)::int AS offline_domains,
      count(*) FILTER (WHERE de.is_warning)::int AS warning_domains,
      count(*) FILTER (WHERE NOT de.is_online AND NOT de.is_offline)::int AS pending_domains,
      count(*) FILTER (WHERE NOT de.enabled)::int AS paused_domains,
      count(*) FILTER (WHERE de.enabled)::int AS active_monitoring_domains,
      count(*) FILTER (WHERE de.has_open_incident)::int AS open_incident_domains,
      count(*) FILTER (WHERE de.ssl_bucket = 'active')::int AS ssl_active_count,
      count(*) FILTER (WHERE de.ssl_bucket = 'expiring')::int AS ssl_expiring_count,
      count(*) FILTER (WHERE de.ssl_bucket = 'expired')::int AS ssl_expired_count,
      count(*) FILTER (WHERE de.ssl_bucket IN ('missing', 'failed'))::int AS ssl_missing_or_failed_count,
      max(de.last_checked_at) AS last_checked_at,
      bool_or(v_search IS NOT NULL AND lower(de.name) LIKE '%' || v_search || '%') AS matched_domain
    FROM domain_enriched de
    GROUP BY de.user_id
  ),
  user_incidents AS (
    SELECT
      mi.user_id,
      count(*) FILTER (WHERE mi.status = 'OPEN')::int AS open_incidents_count,
      count(*)::int AS total_incidents_count
    FROM public.monitoring_incidents mi
    GROUP BY mi.user_id
  ),
  user_rows AS (
    SELECT
      p.id,
      p.email,
      p.full_name,
      p.role,
      p.membership_status,
      p.paid_until,
      p.verified_by_admin,
      p.verified_at,
      public.is_profile_active_paid(p.membership_status, p.verified_by_admin, p.paid_until) AS is_active_paid,
      p.email_verified,
      p.email_verified_at,
      p.verification_status,
      p.org_domain,
      p.org_domain_verified,
      p.org_domain_verified_at,
      p.org_verification_status,
      p.email_alerts_enabled,
      p.alert_email,
      p.created_at,
      p.updated_at,
      COALESCE(s.total_domains, 0) AS total_domains,
      COALESCE(s.online_domains, 0) AS online_domains,
      COALESCE(s.offline_domains, 0) AS offline_domains,
      COALESCE(s.warning_domains, 0) AS warning_domains,
      COALESCE(s.pending_domains, 0) AS pending_domains,
      COALESCE(s.paused_domains, 0) AS paused_domains,
      COALESCE(s.active_monitoring_domains, 0) AS active_monitoring_domains,
      COALESCE(s.ssl_active_count, 0) AS ssl_active_count,
      COALESCE(s.ssl_expiring_count, 0) AS ssl_expiring_count,
      COALESCE(s.ssl_expired_count, 0) AS ssl_expired_count,
      COALESCE(s.ssl_missing_or_failed_count, 0) AS ssl_missing_or_failed_count,
      COALESCE(ui.open_incidents_count, 0) AS open_incidents_count,
      COALESCE(ui.total_incidents_count, 0) AS total_incidents_count,
      s.last_checked_at,
      COALESCE(s.matched_domain, false) AS matched_domain
    FROM public.profiles p
    LEFT JOIN per_user_stats s ON s.user_id = p.id
    LEFT JOIN user_incidents ui ON ui.user_id = p.id
  ),
  global_summary AS (
    SELECT
      count(*)::int AS total_users,
      count(*) FILTER (WHERE is_active_paid)::int AS paid_users,
      COALESCE(sum(total_domains), 0)::int AS total_domains,
      COALESCE(sum(online_domains), 0)::int AS online_domains,
      COALESCE(sum(offline_domains), 0)::int AS offline_domains,
      COALESCE(sum(open_incidents_count), 0)::int AS open_incidents
    FROM user_rows
  ),
  filtered AS (
    SELECT *
    FROM user_rows ur
    WHERE
      (
        v_search IS NULL
        OR lower(ur.email) LIKE '%' || v_search || '%'
        OR lower(COALESCE(ur.full_name, '')) LIKE '%' || v_search || '%'
        OR lower(ur.id::text) LIKE '%' || v_search || '%'
        OR ur.matched_domain
      )
      AND (
        v_sub = 'all'
        OR (v_sub = 'paid' AND ur.is_active_paid)
        OR (v_sub = 'free' AND ur.membership_status = 'FREE')
        OR (
          v_sub = 'expired'
          AND (
            ur.membership_status = 'EXPIRED'
            OR (ur.membership_status = 'PAID' AND NOT ur.is_active_paid)
          )
        )
      )
      AND (
        v_dom_status = 'all'
        OR (v_dom_status = 'has_domains' AND ur.total_domains > 0)
        OR (v_dom_status = 'no_domains' AND ur.total_domains = 0)
        OR (v_dom_status = 'online' AND ur.online_domains > 0)
        OR (v_dom_status = 'offline' AND ur.offline_domains > 0)
        OR (v_dom_status = 'warning' AND ur.warning_domains > 0)
        OR (v_dom_status = 'pending' AND ur.pending_domains > 0)
      )
      AND (
        v_mon_status = 'all'
        OR (v_mon_status = 'active' AND ur.active_monitoring_domains > 0)
        OR (v_mon_status = 'paused' AND ur.paused_domains > 0)
        OR (v_mon_status = 'open_incidents' AND ur.open_incidents_count > 0)
        OR (v_mon_status = 'ssl_issues' AND (ur.ssl_expiring_count > 0 OR ur.ssl_expired_count > 0 OR ur.ssl_missing_or_failed_count > 0))
      )
  ),
  counted AS (
    SELECT count(*)::int AS total_count FROM filtered
  ),
  paged AS (
    SELECT *
    FROM filtered
    ORDER BY created_at DESC, email ASC
    LIMIT v_page_size OFFSET v_offset
  )
  SELECT jsonb_build_object(
    'page', v_page,
    'page_size', v_page_size,
    'total_count', (SELECT total_count FROM counted),
    'summary', (SELECT to_jsonb(gs) FROM global_summary gs),
    'users', COALESCE((SELECT jsonb_agg(to_jsonb(pg) - 'matched_domain') FROM paged pg), '[]'::jsonb)
  )
  INTO v_result;

  RETURN v_result;
END;
$$;

REVOKE EXECUTE ON FUNCTION public.admin_list_monitoring_users(text, text, text, text, integer, integer) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.admin_list_monitoring_users(text, text, text, text, integer, integer) TO authenticated;

-- ============================================================
-- 5. Lazy-loaded, paginated domains for a specific user node
-- ============================================================
CREATE OR REPLACE FUNCTION public.admin_list_user_domains(
  p_user_id uuid,
  p_search text DEFAULT NULL,
  p_domain_status text DEFAULT 'all',
  p_monitoring_status text DEFAULT 'all',
  p_page integer DEFAULT 1,
  p_page_size integer DEFAULT 20
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_page integer := GREATEST(COALESCE(p_page, 1), 1);
  v_page_size integer := LEAST(GREATEST(COALESCE(p_page_size, 20), 1), 100);
  v_offset integer := (v_page - 1) * v_page_size;
  v_search text := NULLIF(lower(trim(COALESCE(p_search, ''))), '');
  v_dom_status text := lower(COALESCE(p_domain_status, 'all'));
  v_mon_status text := lower(COALESCE(p_monitoring_status, 'all'));
  v_result jsonb;
BEGIN
  IF NOT public.is_admin() THEN
    RAISE EXCEPTION 'Not authorized: verified admin role required'
      USING ERRCODE = '42501';
  END IF;

  IF p_user_id IS NULL THEN
    RAISE EXCEPTION 'p_user_id is required';
  END IF;

  WITH base AS (
    SELECT
      d.id,
      d.user_id,
      d.name,
      d.url,
      d.enabled,
      d.check_interval_seconds,
      d.failure_threshold,
      d.consecutive_failures,
      d.alert_email,
      d.health_check_url,
      CASE
        WHEN d.custom_headers IS NOT NULL AND jsonb_typeof(d.custom_headers) = 'object'
          THEN (SELECT COALESCE(array_agg(k ORDER BY k), ARRAY[]::text[]) FROM jsonb_object_keys(d.custom_headers) k)
        ELSE ARRAY[]::text[]
      END AS custom_header_keys,
      d.last_status,
      d.transport_availability,
      d.http_classification,
      d.transport_status,
      d.health_status,
      d.network_status,
      d.http_status_label,
      d.last_status_code,
      d.last_response_time_ms,
      d.last_checked_at,
      d.last_success_at,
      d.last_failure_at,
      d.downtime_started_at,
      d.last_error,
      d.ssl_expires_at,
      d.is_parked,
      d.parked_reason,
      d.reputation_badge,
      d.latest_screenshot_path,
      d.latest_screenshot_at,
      d.latest_screenshot_status,
      d.latest_screenshot_event,
      d.outage_screenshot_path,
      d.outage_screenshot_at,
      d.outage_incident_ref,
      d.recovery_screenshot_path,
      d.recovery_screenshot_at,
      d.recovery_incident_ref,
      d.created_at,
      di.ssl_info,
      di.parked_check,
      di.updated_at AS intel_updated_at,
      (SELECT count(*)::int FROM public.monitoring_incidents mi WHERE mi.domain_id = d.id) AS total_incidents_count,
      (SELECT count(*)::int FROM public.monitoring_incidents mi WHERE mi.domain_id = d.id AND mi.status = 'OPEN') AS open_incidents_count,
      (SELECT count(*)::int FROM public.email_alerts ea WHERE ea.domain_id = d.id) AS email_alerts_count,
      (SELECT count(*)::int FROM public.email_alerts ea WHERE ea.domain_id = d.id AND ea.delivery_status IN ('failed', 'bounced')) AS failed_alerts_count,
      (
        COALESCE(d.transport_availability = 'REACHABLE', false)
        OR (d.last_status_code BETWEEN 200 AND 599)
        OR (d.transport_availability IS NULL AND d.last_status = 'up')
      ) AS is_online,
      (
        NOT (
          COALESCE(d.transport_availability = 'REACHABLE', false)
          OR (d.last_status_code BETWEEN 200 AND 599)
          OR (d.transport_availability IS NULL AND d.last_status = 'up')
        )
        AND (d.transport_availability = 'UNREACHABLE' OR d.last_status = 'down')
      ) AS is_offline,
      (
        (d.last_status_code BETWEEN 300 AND 499)
        OR COALESCE(d.health_status IN ('RESTRICTED', 'DEGRADED'), false)
        OR COALESCE(d.is_parked, false)
      ) AS is_warning,
      CASE
        WHEN COALESCE((di.ssl_info->>'expired')::boolean, false)
          OR upper(COALESCE(di.ssl_info->>'status', '')) = 'EXPIRED'
          OR (d.ssl_expires_at IS NOT NULL AND d.ssl_expires_at < now())
          THEN 'expired'
        WHEN upper(COALESCE(di.ssl_info->>'status', '')) = 'ERROR'
          THEN 'failed'
        WHEN d.ssl_expires_at IS NOT NULL AND d.ssl_expires_at < (now() + interval '14 days')
          THEN 'expiring'
        WHEN d.ssl_expires_at IS NOT NULL OR COALESCE((di.ssl_info->>'found')::boolean, false)
          THEN 'active'
        WHEN upper(COALESCE(di.ssl_info->>'status', '')) = 'UNAVAILABLE'
          THEN 'missing'
        ELSE 'pending'
      END AS ssl_bucket
    FROM public.domains d
    LEFT JOIN public.domain_intel di ON di.domain_id = d.id
    WHERE d.user_id = p_user_id
  ),
  filtered AS (
    SELECT *
    FROM base b
    WHERE
      (
        v_search IS NULL
        OR lower(b.name) LIKE '%' || v_search || '%'
        OR lower(COALESCE(b.url, '')) LIKE '%' || v_search || '%'
      )
      AND (
        v_dom_status IN ('all', 'has_domains', 'no_domains')
        OR (v_dom_status = 'online' AND b.is_online)
        OR (v_dom_status = 'offline' AND b.is_offline)
        OR (v_dom_status = 'warning' AND b.is_warning)
        OR (v_dom_status = 'pending' AND NOT b.is_online AND NOT b.is_offline)
      )
      AND (
        v_mon_status = 'all'
        OR (v_mon_status = 'active' AND b.enabled)
        OR (v_mon_status = 'paused' AND NOT b.enabled)
        OR (v_mon_status = 'open_incidents' AND b.open_incidents_count > 0)
        OR (v_mon_status = 'ssl_issues' AND b.ssl_bucket IN ('expiring', 'expired', 'missing', 'failed'))
      )
  ),
  counted AS (
    SELECT count(*)::int AS total_count FROM filtered
  ),
  paged AS (
    SELECT *
    FROM filtered
    ORDER BY created_at DESC, name ASC
    LIMIT v_page_size OFFSET v_offset
  )
  SELECT jsonb_build_object(
    'page', v_page,
    'page_size', v_page_size,
    'total_count', (SELECT total_count FROM counted),
    'domains', COALESCE(
      (SELECT jsonb_agg(to_jsonb(pg) - 'is_online' - 'is_offline' - 'is_warning') FROM paged pg),
      '[]'::jsonb
    )
  )
  INTO v_result;

  RETURN v_result;
END;
$$;

REVOKE EXECUTE ON FUNCTION public.admin_list_user_domains(uuid, text, text, text, integer, integer) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.admin_list_user_domains(uuid, text, text, text, integer, integer) TO authenticated;

-- ============================================================
-- 6. Admin User Information Page overview + audit log write
-- ============================================================
CREATE OR REPLACE FUNCTION public.admin_get_user_monitoring_overview(
  p_user_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_admin_email text;
  v_profile jsonb;
  v_target_email text;
  v_org_verifications jsonb;
  v_stats jsonb;
  v_recent_incidents jsonb;
  v_recent_alerts jsonb;
BEGIN
  IF NOT public.is_admin() THEN
    RAISE EXCEPTION 'Not authorized: verified admin role required'
      USING ERRCODE = '42501';
  END IF;

  SELECT jsonb_build_object(
    'id', p.id,
    'email', p.email,
    'full_name', p.full_name,
    'role', p.role,
    'membership_status', p.membership_status,
    'paid_until', p.paid_until,
    'verified_by_admin', p.verified_by_admin,
    'verified_at', p.verified_at,
    'is_active_paid', public.is_profile_active_paid(p.membership_status, p.verified_by_admin, p.paid_until),
    'alert_email', p.alert_email,
    'email_alerts_enabled', p.email_alerts_enabled,
    'email_verified', p.email_verified,
    'email_verified_at', p.email_verified_at,
    'verification_status', p.verification_status,
    'org_domain', p.org_domain,
    'org_domain_verified', p.org_domain_verified,
    'org_domain_verified_at', p.org_domain_verified_at,
    'org_verification_status', p.org_verification_status,
    'created_at', p.created_at,
    'updated_at', p.updated_at
  ), p.email
  INTO v_profile, v_target_email
  FROM public.profiles p
  WHERE p.id = p_user_id;

  IF v_profile IS NULL THEN
    RAISE EXCEPTION 'User profile not found'
      USING ERRCODE = 'P0002';
  END IF;

  SELECT email INTO v_admin_email
  FROM public.profiles
  WHERE id = auth.uid();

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
    'admin_viewed_user_detail',
    p_user_id,
    v_target_email,
    jsonb_build_object('source', 'admin_user_detail_page')
  );

  SELECT COALESCE(jsonb_agg(to_jsonb(ov) ORDER BY ov.updated_at DESC), '[]'::jsonb)
  INTO v_org_verifications
  FROM (
    SELECT id, domain, status, verified_at, last_checked_at, last_error, expires_at, created_at, updated_at
    FROM public.organization_domain_verifications
    WHERE user_id = p_user_id
    ORDER BY updated_at DESC
    LIMIT 20
  ) ov;

  WITH domain_enriched AS (
    SELECT
      d.id,
      d.enabled,
      d.last_status,
      d.last_status_code,
      d.transport_availability,
      d.health_status,
      d.last_checked_at,
      d.ssl_expires_at,
      d.is_parked,
      di.ssl_info,
      (
        COALESCE(d.transport_availability = 'REACHABLE', false)
        OR (d.last_status_code BETWEEN 200 AND 599)
        OR (d.transport_availability IS NULL AND d.last_status = 'up')
      ) AS is_online,
      (
        NOT (
          COALESCE(d.transport_availability = 'REACHABLE', false)
          OR (d.last_status_code BETWEEN 200 AND 599)
          OR (d.transport_availability IS NULL AND d.last_status = 'up')
        )
        AND (d.transport_availability = 'UNREACHABLE' OR d.last_status = 'down')
      ) AS is_offline,
      (
        (d.last_status_code BETWEEN 300 AND 499)
        OR COALESCE(d.health_status IN ('RESTRICTED', 'DEGRADED'), false)
        OR COALESCE(d.is_parked, false)
      ) AS is_warning,
      CASE
        WHEN COALESCE((di.ssl_info->>'expired')::boolean, false)
          OR upper(COALESCE(di.ssl_info->>'status', '')) = 'EXPIRED'
          OR (d.ssl_expires_at IS NOT NULL AND d.ssl_expires_at < now())
          THEN 'expired'
        WHEN upper(COALESCE(di.ssl_info->>'status', '')) = 'ERROR'
          THEN 'failed'
        WHEN d.ssl_expires_at IS NOT NULL AND d.ssl_expires_at < (now() + interval '14 days')
          THEN 'expiring'
        WHEN d.ssl_expires_at IS NOT NULL OR COALESCE((di.ssl_info->>'found')::boolean, false)
          THEN 'active'
        WHEN upper(COALESCE(di.ssl_info->>'status', '')) = 'UNAVAILABLE'
          THEN 'missing'
        ELSE 'pending'
      END AS ssl_bucket
    FROM public.domains d
    LEFT JOIN public.domain_intel di ON di.domain_id = d.id
    WHERE d.user_id = p_user_id
  )
  SELECT jsonb_build_object(
    'total_domains', count(*)::int,
    'online_domains', count(*) FILTER (WHERE is_online)::int,
    'offline_domains', count(*) FILTER (WHERE is_offline)::int,
    'warning_domains', count(*) FILTER (WHERE is_warning)::int,
    'pending_domains', count(*) FILTER (WHERE NOT is_online AND NOT is_offline)::int,
    'paused_domains', count(*) FILTER (WHERE NOT enabled)::int,
    'http_2xx', count(*) FILTER (WHERE last_status_code BETWEEN 200 AND 299)::int,
    'http_3xx', count(*) FILTER (WHERE last_status_code BETWEEN 300 AND 399)::int,
    'http_4xx', count(*) FILTER (WHERE last_status_code BETWEEN 400 AND 499)::int,
    'http_5xx', count(*) FILTER (WHERE last_status_code BETWEEN 500 AND 599)::int,
    'ssl_active', count(*) FILTER (WHERE ssl_bucket = 'active')::int,
    'ssl_expiring', count(*) FILTER (WHERE ssl_bucket = 'expiring')::int,
    'ssl_expired', count(*) FILTER (WHERE ssl_bucket = 'expired')::int,
    'ssl_missing_or_failed', count(*) FILTER (WHERE ssl_bucket IN ('missing', 'failed'))::int,
    'latest_checked_at', max(last_checked_at),
    'total_incidents', (SELECT count(*)::int FROM public.monitoring_incidents mi WHERE mi.user_id = p_user_id),
    'open_incidents', (SELECT count(*)::int FROM public.monitoring_incidents mi WHERE mi.user_id = p_user_id AND mi.status = 'OPEN'),
    'email_alerts_total', (SELECT count(*)::int FROM public.email_alerts ea WHERE ea.user_id = p_user_id),
    'email_alerts_delivered', (SELECT count(*)::int FROM public.email_alerts ea WHERE ea.user_id = p_user_id AND ea.delivery_status IN ('delivered', 'accepted')),
    'email_alerts_failed', (SELECT count(*)::int FROM public.email_alerts ea WHERE ea.user_id = p_user_id AND ea.delivery_status IN ('failed', 'bounced'))
  )
  INTO v_stats
  FROM domain_enriched;

  SELECT COALESCE(jsonb_agg(to_jsonb(ri) ORDER BY ri.detected_at DESC), '[]'::jsonb)
  INTO v_recent_incidents
  FROM (
    SELECT
      id, incident_ref, domain_id, domain_name, status, previous_status, new_status,
      detected_at, recovered_at, duration_seconds, http_status, recovery_http_status,
      failure_reason, screenshot_path, screenshot_status, recovery_screenshot_path,
      recovery_screenshot_status, downtime_email_sent, recovery_email_sent
    FROM public.monitoring_incidents
    WHERE user_id = p_user_id
    ORDER BY detected_at DESC
    LIMIT 20
  ) ri;

  SELECT COALESCE(jsonb_agg(to_jsonb(ra) ORDER BY ra.created_at DESC), '[]'::jsonb)
  INTO v_recent_alerts
  FROM (
    SELECT
      id, domain_id, domain_name, incident_id, incident_ref, alert_type,
      previous_status, new_status, subject, recipient, delivery_status,
      sent_ok, error, created_at
    FROM public.email_alerts
    WHERE user_id = p_user_id
    ORDER BY created_at DESC
    LIMIT 30
  ) ra;

  RETURN jsonb_build_object(
    'profile', v_profile,
    'org_verifications', v_org_verifications,
    'stats', v_stats,
    'recent_incidents', v_recent_incidents,
    'recent_alerts', v_recent_alerts
  );
END;
$$;

REVOKE EXECUTE ON FUNCTION public.admin_get_user_monitoring_overview(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.admin_get_user_monitoring_overview(uuid) TO authenticated;
