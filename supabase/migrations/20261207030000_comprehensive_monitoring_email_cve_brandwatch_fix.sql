/*
# Comprehensive Production Fix Migration: Email Lifecycle, Authoritative Monitoring & Incident Audit, CVE Intelligence, and Multi-Tenant Brand Watch

1. Email Delivery Lifecycle
- Adds `http_status` to `public.email_alerts` to preserve exact provider HTTP response codes.

2. Authoritative Availability Model & Historical Incident Audit
- Extends `domains`, `checks`, `monitoring_incidents`, and `domain_status_transitions` with:
  - `transport_availability`: `REACHABLE` | `UNREACHABLE` | `UNKNOWN`
  - `http_classification`: `SUCCESS` | `REDIRECT` | `CLIENT_ERROR` | `RATE_LIMITED` | `SERVER_ERROR` | `NO_HTTP_RESPONSE`
  - Auditable correction columns (`original_previous_status`, `original_new_status`, `original_transition_type`, `correction_reason`, `corrected_at`, `review_status`).
- Audits and reclassifies historical HTTP 4xx/5xx false-positive `DOWN` / `RECOVERED` incidents and status transitions without deleting records.
- Flags ambiguous historical records with `review_status = 'needs_review'` instead of inventing history.

3. CVE Intelligence
- Extends `public.cve_findings` with `data_source`, `advisory_url`, `relevance_tier`, `matched_indicator`, `cisa_kev`, `kev_due_date`, `cvss_version`, `cvss_vector`, `first_seen_at`, `last_scanned_at`, `scan_change_type`.
- Creates `public.cve_scan_runs` with owner-scoped RLS for scan auditability and freshness tracking.

4. Multi-Tenant Brand Watch
- Scopes `brand_keywords`, `brand_watch_domains`, and `brand_watch_runs` per `user_id` with safe backfill of existing rows, per-user uniqueness indexes, and owner-scoped RLS.
- Adds scan telemetry columns (`keywords_scanned`, `results_retrieved`, `duration_ms`, `api_errors`, `sources_used`, certificate metadata).
*/

-- ============================================================
-- 1. Email alerts HTTP status tracking
-- ============================================================
ALTER TABLE public.email_alerts
  ADD COLUMN IF NOT EXISTS http_status integer;

-- ============================================================
-- 2. Authoritative 3-layer availability model & incident audit
-- ============================================================
ALTER TABLE public.domains
  ADD COLUMN IF NOT EXISTS transport_availability text NOT NULL DEFAULT 'UNKNOWN',
  ADD COLUMN IF NOT EXISTS http_classification text NOT NULL DEFAULT 'NO_HTTP_RESPONSE';

ALTER TABLE public.checks
  ADD COLUMN IF NOT EXISTS transport_availability text,
  ADD COLUMN IF NOT EXISTS http_classification text;

ALTER TABLE public.monitoring_incidents
  ADD COLUMN IF NOT EXISTS transport_availability text,
  ADD COLUMN IF NOT EXISTS http_classification text,
  ADD COLUMN IF NOT EXISTS application_health text,
  ADD COLUMN IF NOT EXISTS original_previous_status text,
  ADD COLUMN IF NOT EXISTS original_new_status text,
  ADD COLUMN IF NOT EXISTS original_transition_type text,
  ADD COLUMN IF NOT EXISTS correction_reason text,
  ADD COLUMN IF NOT EXISTS corrected_at timestamptz,
  ADD COLUMN IF NOT EXISTS review_status text;

ALTER TABLE public.domain_status_transitions
  ADD COLUMN IF NOT EXISTS transition_kind text NOT NULL DEFAULT 'availability_transition',
  ADD COLUMN IF NOT EXISTS original_previous_status text,
  ADD COLUMN IF NOT EXISTS original_new_status text,
  ADD COLUMN IF NOT EXISTS correction_reason text,
  ADD COLUMN IF NOT EXISTS corrected_at timestamptz,
  ADD COLUMN IF NOT EXISTS review_status text;

ALTER TABLE public.domain_status_transitions
  DROP CONSTRAINT IF EXISTS domain_status_transitions_previous_status_check,
  DROP CONSTRAINT IF EXISTS domain_status_transitions_new_status_check;

ALTER TABLE public.domain_status_transitions
  ADD CONSTRAINT domain_status_transitions_previous_status_check
  CHECK (previous_status IN (
    'UP', 'DOWN', 'UNKNOWN', 'PAUSED', 'RECOVERED', 'REDIRECTED',
    'RESTRICTED', 'DEGRADED', 'RATE_LIMITED', 'SERVER_ERROR', 'SSL_ERROR',
    'REACHABLE', 'UNREACHABLE', 'SUCCESS', 'REDIRECT', 'CLIENT_ERROR', 'NO_HTTP_RESPONSE'
  )),
  ADD CONSTRAINT domain_status_transitions_new_status_check
  CHECK (new_status IN (
    'UP', 'DOWN', 'UNKNOWN', 'PAUSED', 'RECOVERED', 'REDIRECTED',
    'RESTRICTED', 'DEGRADED', 'RATE_LIMITED', 'SERVER_ERROR', 'SSL_ERROR',
    'REACHABLE', 'UNREACHABLE', 'SUCCESS', 'REDIRECT', 'CLIENT_ERROR', 'NO_HTTP_RESPONSE'
  ));

-- Backfill domains authoritative transport_availability & http_classification
UPDATE public.domains
SET
  last_status = CASE
    WHEN last_status_code BETWEEN 200 AND 599 THEN 'up'
    WHEN transport_status LIKE 'REACHABLE%' OR transport_status = 'SERVER_ERROR' THEN 'up'
    ELSE last_status
  END,
  network_status = CASE
    WHEN last_status_code BETWEEN 200 AND 599 THEN 'ONLINE'
    WHEN transport_status LIKE 'REACHABLE%' OR transport_status = 'SERVER_ERROR' THEN 'ONLINE'
    WHEN last_status = 'down' THEN 'OFFLINE'
    WHEN last_status = 'up' THEN 'ONLINE'
    ELSE 'UNKNOWN'
  END,
  consecutive_failures = CASE
    WHEN last_status_code BETWEEN 200 AND 499 THEN 0
    ELSE consecutive_failures
  END,
  downtime_started_at = CASE
    WHEN last_status_code BETWEEN 200 AND 499 THEN NULL
    ELSE downtime_started_at
  END,
  transport_availability = CASE
    WHEN last_status_code BETWEEN 200 AND 599 THEN 'REACHABLE'
    WHEN transport_status LIKE 'REACHABLE%' OR transport_status = 'SERVER_ERROR' THEN 'REACHABLE'
    WHEN last_status = 'up' THEN 'REACHABLE'
    WHEN last_status = 'down' THEN 'UNREACHABLE'
    ELSE 'UNKNOWN'
  END,
  http_classification = CASE
    WHEN last_status_code BETWEEN 200 AND 299 THEN 'SUCCESS'
    WHEN last_status_code BETWEEN 300 AND 399 THEN 'REDIRECT'
    WHEN last_status_code = 429 THEN 'RATE_LIMITED'
    WHEN last_status_code BETWEEN 400 AND 499 THEN 'CLIENT_ERROR'
    WHEN last_status_code BETWEEN 500 AND 599 THEN 'SERVER_ERROR'
    ELSE 'NO_HTTP_RESPONSE'
  END,
  health_status = CASE
    WHEN last_status_code BETWEEN 200 AND 299 THEN 'HEALTHY'
    WHEN last_status_code BETWEEN 300 AND 399 THEN 'DEGRADED'
    WHEN last_status_code IN (401, 403, 405, 429) THEN 'RESTRICTED'
    WHEN last_status_code BETWEEN 400 AND 499 THEN 'DEGRADED'
    WHEN last_status_code BETWEEN 500 AND 599 THEN 'ERROR'
    WHEN last_status = 'down' THEN 'ERROR'
    ELSE COALESCE(health_status, 'UNKNOWN')
  END;

-- Backfill checks cleanly without deleting any rows
UPDATE public.checks
SET
  status = CASE
    WHEN status_code BETWEEN 200 AND 599 THEN 'up'
    ELSE status
  END,
  network_status = CASE
    WHEN status_code BETWEEN 200 AND 599 THEN 'ONLINE'
    WHEN status = 'up' THEN 'ONLINE'
    ELSE 'OFFLINE'
  END,
  transport_availability = CASE
    WHEN status_code BETWEEN 200 AND 599 THEN 'REACHABLE'
    WHEN status = 'up' THEN 'REACHABLE'
    ELSE 'UNREACHABLE'
  END,
  http_classification = CASE
    WHEN status_code BETWEEN 200 AND 299 THEN 'SUCCESS'
    WHEN status_code BETWEEN 300 AND 399 THEN 'REDIRECT'
    WHEN status_code = 429 THEN 'RATE_LIMITED'
    WHEN status_code BETWEEN 400 AND 499 THEN 'CLIENT_ERROR'
    WHEN status_code BETWEEN 500 AND 599 THEN 'SERVER_ERROR'
    ELSE 'NO_HTTP_RESPONSE'
  END
WHERE transport_availability IS NULL OR http_classification IS NULL OR (status_code BETWEEN 200 AND 599 AND status = 'down');

-- Audit & reclassify historical HTTP 4xx incidents (never silently delete)
UPDATE public.monitoring_incidents
SET
  original_previous_status = COALESCE(original_previous_status, previous_status),
  original_new_status = COALESCE(original_new_status, new_status),
  original_transition_type = COALESCE(original_transition_type, transition_type),
  status = 'RESOLVED',
  new_status = 'REACHABLE',
  transition_type = 'HTTP_RESPONSE_CHANGE',
  tcp_status = 'REACHABLE',
  transport_availability = 'REACHABLE',
  http_classification = CASE WHEN http_status = 429 THEN 'RATE_LIMITED' ELSE 'CLIENT_ERROR' END,
  application_health = CASE WHEN http_status IN (401, 403, 405, 429) THEN 'RESTRICTED' ELSE 'DEGRADED' END,
  recovered_at = COALESCE(recovered_at, updated_at, detected_at),
  duration_seconds = 0,
  review_status = 'reclassified',
  corrected_at = now(),
  correction_reason = 'Audited historical record: HTTP ' || http_status::text || ' response proves the server was transport-REACHABLE, not an UNREACHABLE network outage.',
  failure_reason = 'HTTP ' || http_status::text || ' — Host reachable (audited & reclassified from false downtime)',
  updated_at = now()
WHERE http_status BETWEEN 400 AND 499;

-- Audit historical HTTP 5xx incidents (transport REACHABLE + SERVER_ERROR)
UPDATE public.monitoring_incidents
SET
  original_previous_status = COALESCE(original_previous_status, previous_status),
  original_new_status = COALESCE(original_new_status, new_status),
  original_transition_type = COALESCE(original_transition_type, transition_type),
  tcp_status = 'REACHABLE',
  transport_availability = 'REACHABLE',
  http_classification = 'SERVER_ERROR',
  application_health = 'ERROR',
  transition_type = 'HTTP_RESPONSE_CHANGE',
  new_status = CASE WHEN status = 'RESOLVED' THEN 'REACHABLE' ELSE 'SERVER_ERROR' END,
  review_status = 'reclassified',
  corrected_at = now(),
  correction_reason = 'Audited historical record: HTTP ' || http_status::text || ' indicates host was transport-REACHABLE with SERVER_ERROR.',
  updated_at = now()
WHERE http_status BETWEEN 500 AND 599
  AND review_status IS DISTINCT FROM 'reclassified';

-- Genuine transport outages where http_status IS NULL and failure_reason evidences DNS/timeout/TCP/TLS failure
UPDATE public.monitoring_incidents
SET
  transport_availability = 'UNREACHABLE',
  http_classification = 'NO_HTTP_RESPONSE',
  application_health = 'ERROR',
  review_status = COALESCE(review_status, 'verified')
WHERE http_status IS NULL
  AND failure_reason IS NOT NULL
  AND failure_reason !~* 'HTTP\s*4\d\d'
  AND review_status IS NULL;

-- Insufficient / contradictory evidence: flag for review rather than inventing history
UPDATE public.monitoring_incidents
SET
  review_status = 'needs_review',
  corrected_at = COALESCE(corrected_at, now()),
  correction_reason = COALESCE(
    correction_reason,
    'Flagged for review: missing HTTP status or contradictory failure reason in historical incident.'
  )
WHERE http_status IS NULL
  AND (failure_reason IS NULL OR failure_reason ~* 'HTTP\s*4\d\d')
  AND review_status IS NULL;

-- Audit historical domain_status_transitions where 4xx/5xx was recorded as DOWN or RECOVERED
UPDATE public.domain_status_transitions
SET
  original_previous_status = COALESCE(original_previous_status, previous_status),
  original_new_status = COALESCE(original_new_status, new_status),
  previous_status = CASE
    WHEN previous_http_status BETWEEN 200 AND 299 AND previous_status IN ('DOWN', 'RECOVERED') THEN 'REACHABLE'
    WHEN previous_http_status IN (401, 403, 405) AND previous_status = 'DOWN' THEN 'RESTRICTED'
    WHEN previous_http_status = 429 AND previous_status = 'DOWN' THEN 'RATE_LIMITED'
    WHEN previous_http_status BETWEEN 400 AND 499 AND previous_status = 'DOWN' THEN 'DEGRADED'
    WHEN previous_http_status BETWEEN 500 AND 599 AND previous_status = 'DOWN' THEN 'SERVER_ERROR'
    WHEN previous_http_status IS NULL AND previous_status = 'DOWN' AND new_http_status BETWEEN 200 AND 599 THEN 'UNREACHABLE'
    ELSE previous_status
  END,
  new_status = CASE
    WHEN new_http_status IN (401, 403, 405) AND new_status IN ('DOWN', 'RECOVERED') THEN 'RESTRICTED'
    WHEN new_http_status = 429 AND new_status IN ('DOWN', 'RECOVERED') THEN 'RATE_LIMITED'
    WHEN new_http_status BETWEEN 400 AND 499 AND new_status IN ('DOWN', 'RECOVERED') THEN 'DEGRADED'
    WHEN new_http_status BETWEEN 500 AND 599 AND new_status = 'DOWN' THEN 'SERVER_ERROR'
    ELSE new_status
  END,
  transition_kind = CASE
    WHEN (previous_http_status BETWEEN 200 AND 599 OR previous_http_status IS NULL)
         AND new_http_status BETWEEN 400 AND 499
         AND (previous_status <> 'DOWN' OR previous_http_status BETWEEN 200 AND 599)
      THEN 'http_response_change'
    ELSE transition_kind
  END,
  review_status = 'reclassified',
  corrected_at = now(),
  correction_reason = 'Audited historical transition: returned HTTP ' || COALESCE(new_http_status::text, previous_http_status::text) || ' proves transport was REACHABLE.'
WHERE (new_http_status BETWEEN 400 AND 599 AND new_status IN ('DOWN', 'RECOVERED'))
   OR (previous_http_status BETWEEN 400 AND 599 AND previous_status = 'DOWN');

-- ============================================================
-- 3. CVE findings enhancements & scan run telemetry
-- ============================================================
ALTER TABLE public.cve_findings
  ADD COLUMN IF NOT EXISTS data_source text,
  ADD COLUMN IF NOT EXISTS advisory_url text,
  ADD COLUMN IF NOT EXISTS relevance_tier text NOT NULL DEFAULT 'general_intelligence',
  ADD COLUMN IF NOT EXISTS matched_indicator text,
  ADD COLUMN IF NOT EXISTS cisa_kev boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS kev_due_date date,
  ADD COLUMN IF NOT EXISTS cvss_version text,
  ADD COLUMN IF NOT EXISTS cvss_vector text,
  ADD COLUMN IF NOT EXISTS first_seen_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS last_scanned_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS scan_change_type text NOT NULL DEFAULT 'stored';

-- Backfill user_id and authoritative metadata on existing cve_findings rows
UPDATE public.cve_findings cf
SET
  user_id = COALESCE(cf.user_id, d.user_id),
  data_source = COALESCE(cf.data_source, 'NIST NVD API v2.0'),
  advisory_url = COALESCE(cf.advisory_url, 'https://nvd.nist.gov/vuln/detail/' || cf.cve_id),
  first_seen_at = COALESCE(cf.first_seen_at, cf.scanned_at),
  last_scanned_at = COALESCE(cf.last_scanned_at, cf.scanned_at),
  matched_indicator = COALESCE(cf.matched_indicator, 'Historical keyword lookup (' || d.name || ')')
FROM public.domains d
WHERE cf.domain_id = d.id
  AND (cf.user_id IS NULL OR cf.data_source IS NULL OR cf.advisory_url IS NULL);

CREATE TABLE IF NOT EXISTS public.cve_scan_runs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  domain_id uuid NOT NULL REFERENCES public.domains(id) ON DELETE CASCADE,
  domain_name text NOT NULL,
  status text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'failed')),
  sources_queried jsonb,
  detected_technologies jsonb,
  retrieved_count integer NOT NULL DEFAULT 0,
  new_count integer NOT NULL DEFAULT 0,
  updated_count integer NOT NULL DEFAULT 0,
  unchanged_count integer NOT NULL DEFAULT 0,
  error text,
  started_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  duration_ms integer
);

CREATE INDEX IF NOT EXISTS cve_scan_runs_domain_started_idx
  ON public.cve_scan_runs (domain_id, started_at DESC);

ALTER TABLE public.cve_scan_runs ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.cve_scan_runs FROM PUBLIC, anon;
GRANT SELECT ON public.cve_scan_runs TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.cve_scan_runs TO service_role;

DROP POLICY IF EXISTS "cve_scan_runs_select_own" ON public.cve_scan_runs;
CREATE POLICY "cve_scan_runs_select_own" ON public.cve_scan_runs FOR SELECT
TO authenticated USING (auth.uid() = user_id OR is_admin());

-- ============================================================
-- 4. Multi-tenant Brand Watch isolation & telemetry
-- ============================================================
ALTER TABLE public.brand_keywords
  ALTER COLUMN user_id SET DEFAULT auth.uid();

-- Assign any legacy NULL user_id keywords to the owner of morningstar.com or first admin so existing keywords are preserved
DO $$
DECLARE
  fallback_uid uuid;
BEGIN
  SELECT user_id INTO fallback_uid FROM public.domains WHERE lower(name) = 'morningstar.com' AND user_id IS NOT NULL ORDER BY created_at ASC LIMIT 1;
  IF fallback_uid IS NULL THEN
    SELECT id INTO fallback_uid FROM public.profiles WHERE role = 'admin' ORDER BY created_at ASC LIMIT 1;
  END IF;
  IF fallback_uid IS NULL THEN
    SELECT id INTO fallback_uid FROM public.profiles ORDER BY created_at ASC LIMIT 1;
  END IF;
  IF fallback_uid IS NOT NULL THEN
    UPDATE public.brand_keywords SET user_id = fallback_uid WHERE user_id IS NULL;
  END IF;
END $$;

ALTER TABLE public.brand_keywords
  DROP CONSTRAINT IF EXISTS brand_keywords_keyword_key;

CREATE UNIQUE INDEX IF NOT EXISTS brand_keywords_user_keyword_uidx
  ON public.brand_keywords (user_id, lower(keyword))
  WHERE user_id IS NOT NULL;

DROP POLICY IF EXISTS "anon_select_brand_keywords" ON public.brand_keywords;
DROP POLICY IF EXISTS "anon_insert_brand_keywords" ON public.brand_keywords;
DROP POLICY IF EXISTS "anon_update_brand_keywords" ON public.brand_keywords;
DROP POLICY IF EXISTS "anon_delete_brand_keywords" ON public.brand_keywords;
DROP POLICY IF EXISTS "brand_keywords_select_own" ON public.brand_keywords;
DROP POLICY IF EXISTS "brand_keywords_insert_own" ON public.brand_keywords;
DROP POLICY IF EXISTS "brand_keywords_update_own" ON public.brand_keywords;
DROP POLICY IF EXISTS "brand_keywords_delete_own" ON public.brand_keywords;

CREATE POLICY "brand_keywords_select_own" ON public.brand_keywords FOR SELECT
TO authenticated USING (auth.uid() = user_id OR is_admin());

CREATE POLICY "brand_keywords_insert_own" ON public.brand_keywords FOR INSERT
TO authenticated WITH CHECK (auth.uid() = user_id);

CREATE POLICY "brand_keywords_update_own" ON public.brand_keywords FOR UPDATE
TO authenticated USING (auth.uid() = user_id OR is_admin())
WITH CHECK (auth.uid() = user_id OR is_admin());

CREATE POLICY "brand_keywords_delete_own" ON public.brand_keywords FOR DELETE
TO authenticated USING (auth.uid() = user_id OR is_admin());

REVOKE ALL ON public.brand_keywords FROM anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.brand_keywords TO authenticated;
GRANT ALL ON public.brand_keywords TO service_role;

-- Brand watch runs
ALTER TABLE public.brand_watch_runs
  ADD COLUMN IF NOT EXISTS user_id uuid REFERENCES auth.users(id) ON DELETE CASCADE,
  ADD COLUMN IF NOT EXISTS keywords_scanned integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS results_retrieved integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS duration_ms integer,
  ADD COLUMN IF NOT EXISTS api_errors jsonb,
  ADD COLUMN IF NOT EXISTS sources_used text[];

DO $$
DECLARE
  fallback_uid uuid;
BEGIN
  SELECT user_id INTO fallback_uid FROM public.brand_keywords WHERE user_id IS NOT NULL ORDER BY created_at ASC LIMIT 1;
  IF fallback_uid IS NOT NULL THEN
    UPDATE public.brand_watch_runs SET user_id = fallback_uid WHERE user_id IS NULL;
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS brand_watch_runs_user_started_idx
  ON public.brand_watch_runs (user_id, started_at DESC);

DROP POLICY IF EXISTS "anon_select_brand_watch_runs" ON public.brand_watch_runs;
DROP POLICY IF EXISTS "anon_insert_brand_watch_runs" ON public.brand_watch_runs;
DROP POLICY IF EXISTS "anon_update_brand_watch_runs" ON public.brand_watch_runs;
DROP POLICY IF EXISTS "anon_delete_brand_watch_runs" ON public.brand_watch_runs;
DROP POLICY IF EXISTS "brand_watch_runs_select" ON public.brand_watch_runs;

CREATE POLICY "brand_watch_runs_select_own" ON public.brand_watch_runs FOR SELECT
TO authenticated USING (auth.uid() = user_id OR is_admin());

REVOKE ALL ON public.brand_watch_runs FROM anon;
GRANT SELECT ON public.brand_watch_runs TO authenticated;
GRANT ALL ON public.brand_watch_runs TO service_role;

-- Brand watch discovered domains
ALTER TABLE public.brand_watch_domains
  ADD COLUMN IF NOT EXISTS user_id uuid REFERENCES auth.users(id) ON DELETE CASCADE,
  ADD COLUMN IF NOT EXISTS run_id uuid REFERENCES public.brand_watch_runs(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS certificate_id text,
  ADD COLUMN IF NOT EXISTS certificate_common_name text,
  ADD COLUMN IF NOT EXISTS certificate_not_after timestamptz,
  ADD COLUMN IF NOT EXISTS certificate_count integer NOT NULL DEFAULT 1;

DO $$
DECLARE
  fallback_uid uuid;
BEGIN
  SELECT user_id INTO fallback_uid FROM public.brand_keywords WHERE user_id IS NOT NULL ORDER BY created_at ASC LIMIT 1;
  IF fallback_uid IS NOT NULL THEN
    UPDATE public.brand_watch_domains SET user_id = fallback_uid WHERE user_id IS NULL;
  END IF;
END $$;

ALTER TABLE public.brand_watch_domains
  DROP CONSTRAINT IF EXISTS brand_watch_domains_domain_key;

CREATE UNIQUE INDEX IF NOT EXISTS brand_watch_domains_user_domain_uidx
  ON public.brand_watch_domains (user_id, lower(domain))
  WHERE user_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS brand_watch_domains_user_seen_idx
  ON public.brand_watch_domains (user_id, last_seen DESC);

DROP POLICY IF EXISTS "anon_select_brand_watch_domains" ON public.brand_watch_domains;
DROP POLICY IF EXISTS "anon_insert_brand_watch_domains" ON public.brand_watch_domains;
DROP POLICY IF EXISTS "anon_update_brand_watch_domains" ON public.brand_watch_domains;
DROP POLICY IF EXISTS "anon_delete_brand_watch_domains" ON public.brand_watch_domains;
DROP POLICY IF EXISTS "brand_watch_domains_admin" ON public.brand_watch_domains;
DROP POLICY IF EXISTS "brand_watch_domains_admin_update" ON public.brand_watch_domains;
DROP POLICY IF EXISTS "brand_watch_domains_admin_insert" ON public.brand_watch_domains;
DROP POLICY IF EXISTS "brand_watch_domains_admin_delete" ON public.brand_watch_domains;

CREATE POLICY "brand_watch_domains_select_own" ON public.brand_watch_domains FOR SELECT
TO authenticated USING (auth.uid() = user_id OR is_admin());

CREATE POLICY "brand_watch_domains_update_own" ON public.brand_watch_domains FOR UPDATE
TO authenticated USING (auth.uid() = user_id OR is_admin())
WITH CHECK (auth.uid() = user_id OR is_admin());

REVOKE ALL ON public.brand_watch_domains FROM anon;
GRANT SELECT ON public.brand_watch_domains TO authenticated;
GRANT UPDATE (investigation_status) ON public.brand_watch_domains TO authenticated;
GRANT ALL ON public.brand_watch_domains TO service_role;
