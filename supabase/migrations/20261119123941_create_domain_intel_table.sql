/*
# Domain intelligence cache table

1. New Tables
- `domain_intel`
  - `id` (uuid, primary key)
  - `domain_id` (uuid, references domains, cascade delete, unique) — one intel row per domain
  - `domain_name` (text) — the hostname (denormalized for convenience)
  - `whois` (jsonb) — WHOIS/RDAP record: registrar, registration_date, expiry_date, updated_date, status, name_servers
  - `dns_records` (jsonb) — DNS lookup: A, AAAA, MX, NS, TXT, CNAME, SOA records
  - `network_whois` (jsonb) — IP/network whois: asn, organization, cidr, country, registry
  - `service_scan` (jsonb) — port scan results: array of {port, protocol, state, service}
  - `traceroute` (jsonb) — traceroute hops: array of {hop, host, ip, rtt}
  - `reputation` (jsonb) — VirusTotal reputation: reputation score, malicious_votes, harmless_votes, suspicious_votes, total_engines, last_analysis_date, categories
  - `site_preview` (jsonb) — site content preview: title, description, og_title, og_image, favicon, html_snippet, screenshot_url
  - `error` (text) — error message if lookup failed
  - `updated_at` (timestamptz, default now()) — when intel was last fetched
2. Security
- Enable RLS on domain_intel.
- Single-tenant no-auth app: grant CRUD to anon + authenticated.
- All policies use USING(true)/WITH CHECK(true) — data is intentionally shared.
3. Notes
- This is a cache table; the edge function populates it and the frontend reads it.
- One row per domain (unique domain_id), upserted on each lookup.
*/

CREATE TABLE IF NOT EXISTS domain_intel (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  domain_id uuid UNIQUE NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  domain_name text NOT NULL,
  whois jsonb,
  dns_records jsonb,
  network_whois jsonb,
  service_scan jsonb,
  traceroute jsonb,
  reputation jsonb,
  site_preview jsonb,
  error text,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS domain_intel_domain_id_idx ON domain_intel (domain_id);

ALTER TABLE domain_intel ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON domain_intel TO anon, authenticated;

DROP POLICY IF EXISTS "anon_select_domain_intel" ON domain_intel;
CREATE POLICY "anon_select_domain_intel" ON domain_intel FOR SELECT
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_domain_intel" ON domain_intel;
CREATE POLICY "anon_insert_domain_intel" ON domain_intel FOR INSERT
  TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_update_domain_intel" ON domain_intel;
CREATE POLICY "anon_update_domain_intel" ON domain_intel FOR UPDATE
  TO anon, authenticated USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_domain_intel" ON domain_intel;
CREATE POLICY "anon_delete_domain_intel" ON domain_intel FOR DELETE
  TO anon, authenticated USING (true);