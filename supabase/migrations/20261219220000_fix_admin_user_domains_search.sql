/*
# Fix admin_list_user_domains when searching by user email, name, or account ID

When an administrator searches the Monitoring Tree by a user's email address,
full name, or UUID (e.g. `rahulgupta7045@gmail.com`), the parent user node
matches and displays e.g. "7 domains", but previously `admin_list_user_domains`
also filtered `domains.name` / `domains.url` against that email/name/ID —
returning 0 domains.

Fix:
- If `p_search` matches the target user's `email`, `full_name`, or `id`,
  return all of that user's monitored domains (still honoring
  `p_domain_status` and `p_monitoring_status`).
- Otherwise, filter the user's domains by `name` / `url` as before.
- Preserves verified `public.is_admin()` guard, `SECURITY DEFINER`, fixed
  `search_path`, and `REVOKE`/`GRANT` permissions.
*/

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
  v_user_matches_search boolean := false;
  v_result jsonb;
BEGIN
  IF NOT public.is_admin() THEN
    RAISE EXCEPTION 'Not authorized: verified admin role required'
      USING ERRCODE = '42501';
  END IF;

  IF p_user_id IS NULL THEN
    RAISE EXCEPTION 'p_user_id is required';
  END IF;

  IF v_search IS NOT NULL THEN
    SELECT (
      lower(COALESCE(p.email, '')) LIKE '%' || v_search || '%'
      OR lower(COALESCE(p.full_name, '')) LIKE '%' || v_search || '%'
      OR lower(p.id::text) LIKE '%' || v_search || '%'
    )
    INTO v_user_matches_search
    FROM public.profiles p
    WHERE p.id = p_user_id;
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
        OR COALESCE(v_user_matches_search, false)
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
