/*
# Separate Outage & Recovery Screenshot Columns on Domains

Preserves the OFFLINE Incident Screenshot separately from the ONLINE Recovery Screenshot
on `public.domains`, preventing recovery transitions or failed recovery captures from
overwriting or masquerading as the earlier outage screenshot.
*/

ALTER TABLE public.domains
  ADD COLUMN IF NOT EXISTS outage_screenshot_path text,
  ADD COLUMN IF NOT EXISTS outage_screenshot_at timestamptz,
  ADD COLUMN IF NOT EXISTS outage_screenshot_status text,
  ADD COLUMN IF NOT EXISTS outage_screenshot_error text,
  ADD COLUMN IF NOT EXISTS outage_incident_ref text,
  ADD COLUMN IF NOT EXISTS recovery_screenshot_path text,
  ADD COLUMN IF NOT EXISTS recovery_screenshot_at timestamptz,
  ADD COLUMN IF NOT EXISTS recovery_screenshot_status text,
  ADD COLUMN IF NOT EXISTS recovery_screenshot_error text,
  ADD COLUMN IF NOT EXISTS recovery_incident_ref text;

-- Backfill from latest monitoring_incidents per domain where available
WITH latest_inc AS (
  SELECT DISTINCT ON (domain_id)
    domain_id,
    incident_ref,
    screenshot_path,
    screenshot_captured_at,
    screenshot_status,
    screenshot_error,
    recovery_screenshot_path,
    recovery_screenshot_captured_at,
    recovery_screenshot_status,
    recovery_screenshot_error
  FROM public.monitoring_incidents
  WHERE domain_id IS NOT NULL
  ORDER BY domain_id, detected_at DESC
)
UPDATE public.domains d
SET
  outage_screenshot_path = COALESCE(d.outage_screenshot_path, li.screenshot_path),
  outage_screenshot_at = COALESCE(d.outage_screenshot_at, li.screenshot_captured_at),
  outage_screenshot_status = COALESCE(d.outage_screenshot_status, li.screenshot_status),
  outage_screenshot_error = COALESCE(d.outage_screenshot_error, li.screenshot_error),
  outage_incident_ref = COALESCE(d.outage_incident_ref, CASE WHEN li.screenshot_path IS NOT NULL OR li.screenshot_status IS NOT NULL THEN li.incident_ref ELSE NULL END),
  recovery_screenshot_path = COALESCE(d.recovery_screenshot_path, li.recovery_screenshot_path),
  recovery_screenshot_at = COALESCE(d.recovery_screenshot_at, li.recovery_screenshot_captured_at),
  recovery_screenshot_status = COALESCE(d.recovery_screenshot_status, li.recovery_screenshot_status),
  recovery_screenshot_error = COALESCE(d.recovery_screenshot_error, li.recovery_screenshot_error),
  recovery_incident_ref = COALESCE(d.recovery_incident_ref, CASE WHEN li.recovery_screenshot_path IS NOT NULL OR li.recovery_screenshot_status IS NOT NULL THEN li.incident_ref ELSE NULL END)
FROM latest_inc li
WHERE d.id = li.domain_id;
