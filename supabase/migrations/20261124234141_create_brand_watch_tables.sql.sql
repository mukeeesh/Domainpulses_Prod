/*
# Global brand keyword monitoring (Morningstar brand protection)

1. New Tables
- `brand_keywords`
  - `id` (uuid, primary key)
  - `keyword` (text, not null, unique) — brand term searched across public
    certificate-transparency logs (e.g. "morningstar", "morningstar inc")
  - `active` (boolean, default true)
  - `created_at` (timestamptz)
- `brand_watch_domains`
  - `id` (uuid, primary key)
  - `domain` (text, not null, unique) — discovered hostname
  - `matched_keyword` (text, not null) — which brand keyword it matched
  - `discovered_via` (text, not null) — source, e.g. 'crt.sh' (certificate
    transparency) or 'candidate-probe'
  - `classification` (text, not null) — 'likely-legitimate' (known company
    TLD/subdomain), 'suspicious', or 'unknown'
  - `abuse_type` (text) — 'typosquatting' | 'keyword' | 'impersonation' | 'homoglyph' | null
  - `risk_severity` (text, not null) — 'low' | 'medium' | 'high' | 'critical'
  - `whois` (jsonb) — registrar, registration_date, name_servers, status from RDAP
  - `evidence` (jsonb) — certificate issuer, first/last seen, page title, edit distance
  - `investigation_status` (text, not null, default 'new') — 'new' | 'investigating' | 'whitelisted' | 'resolved'
  - `email_sent` (boolean, default false)
  - `email_error` (text)
  - `first_seen` / `last_seen` (timestamptz)
- `brand_watch_runs`
  - `id` (uuid, primary key)
  - `started_at` / `finished_at` (timestamptz)
  - `domains_scanned` (integer)
  - `new_findings` (integer)
  - `status` (text, not null) — 'running' | 'completed' | 'failed'
  - `error` (text)

2. Seed Data
- Four default Morningstar brand keywords are inserted idempotently:
  'morningstar', 'morningstar inc', 'morningstar investment', 'morningstar portfolio'.

3. Indexes
- `brand_watch_domains(risk_severity, last_seen desc)` — risk-sorted views
- `brand_watch_domains(classification)` — filter legitimate vs suspicious

4. Security
- RLS enabled on all three tables.
- Single-tenant no-auth app: grants and policies target anon + authenticated
  with USING(true)/WITH CHECK(true) — same model as existing tables.
- `investigation_status` is a workflow field the operator legitimately edits
  from the dashboard, so full CRUD is intentional here.
5. Notes
- Non-destructive; no existing tables are altered.
*/

CREATE TABLE IF NOT EXISTS brand_keywords (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  keyword text UNIQUE NOT NULL,
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS brand_watch_domains (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  domain text UNIQUE NOT NULL,
  matched_keyword text NOT NULL,
  discovered_via text NOT NULL,
  classification text NOT NULL DEFAULT 'unknown',
  abuse_type text,
  risk_severity text NOT NULL DEFAULT 'low',
  whois jsonb,
  evidence jsonb,
  investigation_status text NOT NULL DEFAULT 'new',
  email_sent boolean NOT NULL DEFAULT false,
  email_error text,
  first_seen timestamptz NOT NULL DEFAULT now(),
  last_seen timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS brand_watch_runs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  started_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  domains_scanned integer NOT NULL DEFAULT 0,
  new_findings integer NOT NULL DEFAULT 0,
  status text NOT NULL DEFAULT 'running',
  error text
);

INSERT INTO brand_keywords (keyword)
VALUES
  ('morningstar'),
  ('morningstar inc'),
  ('morningstar investment'),
  ('morningstar portfolio')
ON CONFLICT (keyword) DO NOTHING;

CREATE INDEX IF NOT EXISTS brand_watch_domains_risk_idx
  ON brand_watch_domains (risk_severity, last_seen DESC);
CREATE INDEX IF NOT EXISTS brand_watch_domains_classification_idx
  ON brand_watch_domains (classification);

ALTER TABLE brand_keywords ENABLE ROW LEVEL SECURITY;
ALTER TABLE brand_watch_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE brand_watch_runs ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON brand_keywords TO anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON brand_watch_domains TO anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON brand_watch_runs TO anon, authenticated;

DROP POLICY IF EXISTS "anon_select_brand_keywords" ON brand_keywords;
CREATE POLICY "anon_select_brand_keywords" ON brand_keywords FOR SELECT
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_brand_keywords" ON brand_keywords;
CREATE POLICY "anon_insert_brand_keywords" ON brand_keywords FOR INSERT
  TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_update_brand_keywords" ON brand_keywords;
CREATE POLICY "anon_update_brand_keywords" ON brand_keywords FOR UPDATE
  TO anon, authenticated USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_brand_keywords" ON brand_keywords;
CREATE POLICY "anon_delete_brand_keywords" ON brand_keywords FOR DELETE
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_select_brand_watch_domains" ON brand_watch_domains;
CREATE POLICY "anon_select_brand_watch_domains" ON brand_watch_domains FOR SELECT
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_brand_watch_domains" ON brand_watch_domains;
CREATE POLICY "anon_insert_brand_watch_domains" ON brand_watch_domains FOR INSERT
  TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_update_brand_watch_domains" ON brand_watch_domains;
CREATE POLICY "anon_update_brand_watch_domains" ON brand_watch_domains FOR UPDATE
  TO anon, authenticated USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_brand_watch_domains" ON brand_watch_domains;
CREATE POLICY "anon_delete_brand_watch_domains" ON brand_watch_domains FOR DELETE
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_select_brand_watch_runs" ON brand_watch_runs;
CREATE POLICY "anon_select_brand_watch_runs" ON brand_watch_runs FOR SELECT
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_brand_watch_runs" ON brand_watch_runs;
CREATE POLICY "anon_insert_brand_watch_runs" ON brand_watch_runs FOR INSERT
  TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_update_brand_watch_runs" ON brand_watch_runs;
CREATE POLICY "anon_update_brand_watch_runs" ON brand_watch_runs FOR UPDATE
  TO anon, authenticated USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_brand_watch_runs" ON brand_watch_runs;
CREATE POLICY "anon_delete_brand_watch_runs" ON brand_watch_runs FOR DELETE
  TO anon, authenticated USING (true);
