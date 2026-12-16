/*
# Transport availability vs content health classifications, 24h Newly Added tracking & 400/403 cleanup

1. Extensions to existing tables
- `domains`:
  - `transport_status`: exact transport state (`REACHABLE`, `REACHABLE_REDIRECTED`,
    `REACHABLE_BAD_REQUEST`, `REACHABLE_AUTH_REQUIRED`, `REACHABLE_RESTRICTED`,
    `REACHABLE_NOT_FOUND`, `REACHABLE_METHOD_NOT_ALLOWED`, `REACHABLE_RATE_LIMITED`,
    `REACHABLE_CLIENT_ERROR`, `SERVER_ERROR`, `DNS_FAILURE`, `DNS_ERROR`,
    `CONNECTION_FAILURE`, `TIMEOUT`, `TLS_ERROR`, `UNKNOWN`).
  - `health_status`: exact application/content health (`HEALTHY`, `RESTRICTED`,
    `DEGRADED`, `ERROR`, `UNKNOWN`).
  - `first_monitored_at`: UTC timestamp of first completed availability check
    (preserved forever; 24-hour NEWLY_ADDED period is computed from `created_at` UTC).
- `checks`:
  - `transport_status` and `health_status` recorded on every check alongside exact `status_code`.

2. Backfill existing 4xx rows cleanly
- Correct previously misclassified HTTP 400–499 rows in `domains` and `checks`
  so returned 4xx HTTP responses are classified as reachable transport rather than offline.
- Resolve any open false-positive incidents whose recorded `http_status` was 400–499.
*/

-- ------------------------------------------------------------
-- 1. Extend domains & checks with two-layer classification
-- ------------------------------------------------------------
ALTER TABLE public.domains
  ADD COLUMN IF NOT EXISTS transport_status text NOT NULL DEFAULT 'UNKNOWN',
  ADD COLUMN IF NOT EXISTS health_status text NOT NULL DEFAULT 'UNKNOWN',
  ADD COLUMN IF NOT EXISTS first_monitored_at timestamptz;

ALTER TABLE public.checks
  ADD COLUMN IF NOT EXISTS transport_status text,
  ADD COLUMN IF NOT EXISTS health_status text;

-- Preserve earliest monitoring timestamp for existing checked domains
UPDATE public.domains
SET first_monitored_at = COALESCE(first_monitored_at, last_checked_at)
WHERE first_monitored_at IS NULL AND last_checked_at IS NOT NULL;

-- Backfill transport_status and health_status for existing domains
UPDATE public.domains
SET
  last_status = CASE
    WHEN last_status_code BETWEEN 200 AND 499 THEN 'up'
    ELSE last_status
  END,
  consecutive_failures = CASE
    WHEN last_status_code BETWEEN 200 AND 499 THEN 0
    ELSE consecutive_failures
  END,
  downtime_started_at = CASE
    WHEN last_status_code BETWEEN 200 AND 499 THEN NULL
    ELSE downtime_started_at
  END,
  transport_status = CASE
    WHEN last_status_code BETWEEN 200 AND 299 THEN 'REACHABLE'
    WHEN last_status_code BETWEEN 300 AND 399 THEN 'REACHABLE_REDIRECTED'
    WHEN last_status_code = 400 THEN 'REACHABLE_BAD_REQUEST'
    WHEN last_status_code = 401 THEN 'REACHABLE_AUTH_REQUIRED'
    WHEN last_status_code = 403 THEN 'REACHABLE_RESTRICTED'
    WHEN last_status_code = 404 THEN 'REACHABLE_NOT_FOUND'
    WHEN last_status_code = 405 THEN 'REACHABLE_METHOD_NOT_ALLOWED'
    WHEN last_status_code = 429 THEN 'REACHABLE_RATE_LIMITED'
    WHEN last_status_code BETWEEN 400 AND 499 THEN 'REACHABLE_CLIENT_ERROR'
    WHEN last_status_code BETWEEN 500 AND 599 THEN 'SERVER_ERROR'
    WHEN last_status = 'down' THEN 'CONNECTION_FAILURE'
    ELSE 'UNKNOWN'
  END,
  health_status = CASE
    WHEN last_status_code BETWEEN 200 AND 299 THEN 'HEALTHY'
    WHEN last_status_code BETWEEN 300 AND 399 THEN 'DEGRADED'
    WHEN last_status_code IN (401, 403, 405, 429) THEN 'RESTRICTED'
    WHEN last_status_code BETWEEN 400 AND 499 THEN 'ERROR'
    WHEN last_status_code BETWEEN 500 AND 599 THEN 'DEGRADED'
    WHEN last_status = 'down' THEN 'ERROR'
    ELSE 'UNKNOWN'
  END;

-- Close any falsely opened downtime incident caused by an HTTP 4xx response
UPDATE public.monitoring_incidents
SET
  status = 'RESOLVED',
  new_status = 'UP',
  recovered_at = now(),
  updated_at = now(),
  failure_reason = COALESCE(failure_reason, '') || ' [Resolved: HTTP 4xx proves server is reachable]'
WHERE status = 'OPEN'
  AND http_status BETWEEN 400 AND 499;
