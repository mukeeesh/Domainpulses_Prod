/*
# Always sort active PAID users first in Admin Monitoring Tree pagination

Updates `public.admin_list_monitoring_users(...)` so rows are ordered by:
  1. `is_active_paid DESC` (confirmed active paid members always on top)
  2. `created_at DESC`
  3. `email ASC`
Preserves `public.is_admin()` guard, `SECURITY DEFINER`, fixed `search_path`,
and `REVOKE`/`GRANT` permissions.
*/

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
    ORDER BY is_active_paid DESC, created_at DESC, email ASC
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
