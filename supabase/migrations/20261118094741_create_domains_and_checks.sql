/*
# Domain monitoring schema

1. New Tables
- `domains`
  - `id` (uuid, primary key)
  - `name` (text, unique, not null) — the domain/host being monitored
  - `url` (text, not null) — full URL to check (e.g. https://example.com)
  - `enabled` (boolean, default true) — whether checks are active
  - `check_interval_seconds` (integer, default 300) — desired interval between checks
  - `last_status` (text) — most recent status: 'up', 'down', 'unknown'
  - `last_response_time_ms` (integer) — most recent response time
  - `last_status_code` (integer) — most recent HTTP status code
  - `last_checked_at` (timestamptz) — when last checked
  - `ssl_expires_at` (timestamptz) — SSL cert expiry date
  - `created_at` (timestamptz, default now())
- `checks`
  - `id` (uuid, primary key)
  - `domain_id` (uuid, references domains, cascade delete)
  - `status` (text, not null) — 'up' or 'down'
  - `status_code` (integer) — HTTP status code
  - `response_time_ms` (integer) — response time in ms
  - `error` (text) — error message if any
  - `checked_at` (timestamptz, default now())
2. Indexes
- `checks(domain_id, checked_at desc)` — fast history lookups
- `domains(enabled)` — filter active domains
3. Security
- Enable RLS on both tables.
- Single-tenant no-auth app: grant CRUD to anon + authenticated.
- All policies use `USING (true)` / `WITH CHECK (true)` because data is intentionally shared.
4. Notes
- No user_id / auth — this is a shared single-dashboard tool.
*/

CREATE TABLE IF NOT EXISTS domains (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text UNIQUE NOT NULL,
  url text NOT NULL,
  enabled boolean NOT NULL DEFAULT true,
  check_interval_seconds integer NOT NULL DEFAULT 300,
  last_status text DEFAULT 'unknown',
  last_response_time_ms integer,
  last_status_code integer,
  last_checked_at timestamptz,
  ssl_expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS checks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  domain_id uuid NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  status text NOT NULL,
  status_code integer,
  response_time_ms integer,
  error text,
  checked_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS checks_domain_id_checked_at_idx ON checks (domain_id, checked_at DESC);
CREATE INDEX IF NOT EXISTS domains_enabled_idx ON domains (enabled);

ALTER TABLE domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE checks ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON domains TO anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON checks TO anon, authenticated;

DROP POLICY IF EXISTS "anon_select_domains" ON domains;
CREATE POLICY "anon_select_domains" ON domains FOR SELECT
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_domains" ON domains;
CREATE POLICY "anon_insert_domains" ON domains FOR INSERT
  TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_update_domains" ON domains;
CREATE POLICY "anon_update_domains" ON domains FOR UPDATE
  TO anon, authenticated USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_domains" ON domains;
CREATE POLICY "anon_delete_domains" ON domains FOR DELETE
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_select_checks" ON checks;
CREATE POLICY "anon_select_checks" ON checks FOR SELECT
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_checks" ON checks;
CREATE POLICY "anon_insert_checks" ON checks FOR INSERT
  TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_update_checks" ON checks;
CREATE POLICY "anon_update_checks" ON checks FOR UPDATE
  TO anon, authenticated USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_checks" ON checks;
CREATE POLICY "anon_delete_checks" ON checks FOR DELETE
  TO anon, authenticated USING (true);