/*
# Parked domain detection, Morningstar brand abuse alerts, and CVE findings

1. Modified Tables
- `domains`
  - `is_parked` (boolean, default false) — true when the domain was detected as a parked domain
  - `parked_reason` (text) — human-readable evidence for the parked classification
  - `parked_checked_at` (timestamptz) — when parked detection last ran
  No existing columns are changed; defaults fill existing rows with false/null.

2. New Tables
- `brand_abuse_alerts`
  - `id` (uuid, primary key)
  - `domain_id` (uuid, references domains, cascade delete) — the monitored domain that triggered the alert
  - `matched_domain` (text, not null) — the suspicious hostname that resembles the brand
  - `abuse_type` (text, not null) — 'typosquatting' | 'keyword' | 'impersonation' | 'homoglyph'
  - `risk_severity` (text, not null) — 'low' | 'medium' | 'high' | 'critical'
  - `evidence` (jsonb) — detection details: edit distance, matched keyword, page title, registrar, snippets
  - `email_sent` (boolean, default false) — whether the alert email was delivered
  - `email_error` (text) — delivery error, if any
  - `detected_at` (timestamptz, default now())
- `cve_findings`
  - `id` (uuid, primary key)
  - `domain_id` (uuid, references domains, cascade delete)
  - `cve_id` (text, not null) — e.g. CVE-2024-1234
  - `description` (text)
  - `cvss_score` (numeric) — base severity score
  - `severity` (text) — LOW | MEDIUM | HIGH | CRITICAL
  - `published_date` (timestamptz)
  - `last_modified_date` (timestamptz)
  - `source_identifier` (text)
  - `reference_links` (jsonb) — list of advisory URLs
  - `scanned_at` (timestamptz, default now())
  - unique per (domain_id, cve_id)
- `app_settings`
  - `id` (text, primary key, always 'alert_email') — single-row settings table
  - `email` (text) — destination for brand-abuse alert emails
  - `updated_at` (timestamptz, default now())

3. Indexes
- `brand_abuse_alerts(domain_id, detected_at desc)` — per-domain alert history
- `cve_findings(domain_id)` — per-domain CVE list

4. Security
- RLS enabled on all three new tables.
- Single-tenant no-auth app: grants and policies target anon + authenticated with
  USING(true)/WITH CHECK(true) because data is intentionally shared (same model as
  the existing `domains`, `checks`, and `domain_intel` tables).
5. Notes
- Non-destructive: only ADDs columns/tables. Existing data is untouched.
- `app_settings` is restricted to one row via the fixed primary key 'alert_email'.
- The CVE references column is named `reference_links` because `references` is a
  reserved SQL keyword.
*/

ALTER TABLE domains
  ADD COLUMN IF NOT EXISTS is_parked boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS parked_reason text,
  ADD COLUMN IF NOT EXISTS parked_checked_at timestamptz;

CREATE TABLE IF NOT EXISTS brand_abuse_alerts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  domain_id uuid NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  matched_domain text NOT NULL,
  abuse_type text NOT NULL,
  risk_severity text NOT NULL,
  evidence jsonb,
  email_sent boolean NOT NULL DEFAULT false,
  email_error text,
  detected_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS brand_abuse_alerts_domain_id_idx
  ON brand_abuse_alerts (domain_id, detected_at DESC);

CREATE TABLE IF NOT EXISTS cve_findings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  domain_id uuid NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  cve_id text NOT NULL,
  description text,
  cvss_score numeric,
  severity text,
  published_date timestamptz,
  last_modified_date timestamptz,
  source_identifier text,
  reference_links jsonb,
  scanned_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (domain_id, cve_id)
);

CREATE INDEX IF NOT EXISTS cve_findings_domain_id_idx ON cve_findings (domain_id);

CREATE TABLE IF NOT EXISTS app_settings (
  id text PRIMARY KEY DEFAULT 'alert_email',
  email text,
  updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE brand_abuse_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE cve_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_settings ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON brand_abuse_alerts TO anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON cve_findings TO anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON app_settings TO anon, authenticated;

DROP POLICY IF EXISTS "anon_select_brand_abuse_alerts" ON brand_abuse_alerts;
CREATE POLICY "anon_select_brand_abuse_alerts" ON brand_abuse_alerts FOR SELECT
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_brand_abuse_alerts" ON brand_abuse_alerts;
CREATE POLICY "anon_insert_brand_abuse_alerts" ON brand_abuse_alerts FOR INSERT
  TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_update_brand_abuse_alerts" ON brand_abuse_alerts;
CREATE POLICY "anon_update_brand_abuse_alerts" ON brand_abuse_alerts FOR UPDATE
  TO anon, authenticated USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_brand_abuse_alerts" ON brand_abuse_alerts;
CREATE POLICY "anon_delete_brand_abuse_alerts" ON brand_abuse_alerts FOR DELETE
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_select_cve_findings" ON cve_findings;
CREATE POLICY "anon_select_cve_findings" ON cve_findings FOR SELECT
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_cve_findings" ON cve_findings;
CREATE POLICY "anon_insert_cve_findings" ON cve_findings FOR INSERT
  TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_update_cve_findings" ON cve_findings;
CREATE POLICY "anon_update_cve_findings" ON cve_findings FOR UPDATE
  TO anon, authenticated USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_cve_findings" ON cve_findings;
CREATE POLICY "anon_delete_cve_findings" ON cve_findings FOR DELETE
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_select_app_settings" ON app_settings;
CREATE POLICY "anon_select_app_settings" ON app_settings FOR SELECT
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_app_settings" ON app_settings;
CREATE POLICY "anon_insert_app_settings" ON app_settings FOR INSERT
  TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_update_app_settings" ON app_settings;
CREATE POLICY "anon_update_app_settings" ON app_settings FOR UPDATE
  TO anon, authenticated USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_app_settings" ON app_settings;
CREATE POLICY "anon_delete_app_settings" ON app_settings FOR DELETE
  TO anon, authenticated USING (true);
